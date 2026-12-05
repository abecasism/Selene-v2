// Package fw genera y aplica las reglas nftables de Macgtw.
//
// Estructura: Base() crea tabla, sets y cadenas una sola vez (reemplazo
// atómico). Sync() reescribe solo el contenido derivado de la configuración
// (clientes habilitados, reglas IP/CIDR, puertos publicados) en una única
// transacción y NO toca el set dinámico `allowed4`, que alimenta el DNS.
//
// Orden de evaluación en la cadena dev_out (igual que el motor de políticas):
//
//	bloqueos del cliente, dinámico (DNS), permisos del cliente,
//	bloqueos de plantillas, permisos de plantillas, default-deny.
package fw

import (
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"selene/internal/policy"
)

const (
	Table    = "selene"
	NatTable = "selene_nat"
)

// NFLOG: grupo 2 recibe los drops, grupo 3 las conexiones nuevas permitidas.
const (
	LogGroupDeny  = 2
	LogGroupAllow = 3
)

var ifaceRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,15}$`)

type Config struct {
	DevIf    string // red de desarrollo (Internal Network)
	UplinkIf string // salida (NAT de VirtualBox)
	MgmtIf   string // gestión (Host-Only)
	// AdminSrc: orígenes autorizados a usar los servicios de MgmtIf y a
	// alcanzar los puertos publicados.
	AdminSrc []netip.Prefix
	// AdminTCP: puertos TCP de Macgtw accesibles desde AdminSrc (UI, ssh).
	AdminTCP []uint16
}

func (c Config) validate() error {
	for _, n := range []string{c.DevIf, c.UplinkIf, c.MgmtIf} {
		if !ifaceRe.MatchString(n) {
			return fmt.Errorf("interfaz inválida %q", n)
		}
	}
	if c.DevIf == c.UplinkIf || c.DevIf == c.MgmtIf || c.UplinkIf == c.MgmtIf {
		return fmt.Errorf("las tres interfaces deben ser distintas")
	}
	if len(c.AdminSrc) == 0 {
		return fmt.Errorf("AdminSrc vacío: nadie podría administrar Macgtw")
	}
	for _, p := range c.AdminSrc {
		if !p.Addr().Is4() {
			return fmt.Errorf("AdminSrc solo admite IPv4: %v", p)
		}
	}
	return nil
}

// level y acción de cada set interval de reglas estáticas.
type setDef struct{ level, action string } // level: c|t ; action: allow|block

var setDefs = []setDef{
	{"c", "block"}, {"c", "allow"}, {"t", "block"}, {"t", "allow"},
}

func (d setDef) plain() string  { return d.action + "_" + d.level }
func (d setDef) ported() string { return d.action + "_" + d.level + "_p" }
func (d setDef) all() string    { return d.action + "_all_" + d.level }

func addrList(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

func portList(ps []uint16) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = fmt.Sprint(p)
	}
	return strings.Join(s, ", ")
}

// Base devuelve el script que (re)crea la infraestructura. Aplicarlo vacía los
// sets dinámicos y los de configuración: después hay que llamar a Sync.
func Base(c Config) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }

	// Idiom de reemplazo atómico: declarar, borrar y definir.
	w("table inet %s", Table)
	w("delete table inet %s", Table)
	w("table ip %s", NatTable)
	w("delete table ip %s", NatTable)

	w("table inet %s {", Table)
	w("  set enabled { type ether_addr . ipv4_addr; }")
	w("  set allowed4 { type ipv4_addr . ipv4_addr; flags timeout; }")
	w("  set nonpublic4 { type ipv4_addr; flags interval; elements = { %s } }", addrList(policy.NonPublicV4))
	for _, d := range setDefs {
		w("  set %s { type ipv4_addr . ipv4_addr; flags interval; }", d.plain())
		w("  set %s { type ipv4_addr . ipv4_addr . inet_proto . inet_service; flags interval; }", d.ported())
		w("  set %s { type ipv4_addr; }", d.all())
	}

	w("  chain ok {")
	w("    ct state new log group %d prefix \"selene-allow \"", LogGroupAllow)
	w("    accept")
	w("  }")

	w("  chain input {")
	w("    type filter hook input priority filter; policy drop;")
	w("    ct state established,related accept")
	w("    ct state invalid drop")
	w("    iif lo accept")
	// Lado desarrollo: solo DHCP y DNS (y ping al gateway). Nada más.
	w("    iifname \"%s\" udp dport 67 accept", c.DevIf)
	w("    iifname \"%s\" meta l4proto { udp, tcp } th dport 53 accept", c.DevIf)
	w("    iifname \"%s\" icmp type echo-request accept", c.DevIf)
	// Lado gestión: solo administradores y solo los puertos declarados.
	w("    iifname \"%s\" ip saddr { %s } icmp type echo-request accept", c.MgmtIf, addrList(c.AdminSrc))
	if len(c.AdminTCP) > 0 {
		w("    iifname \"%s\" ip saddr { %s } tcp dport { %s } accept", c.MgmtIf, addrList(c.AdminSrc), portList(c.AdminTCP))
	}
	w("    log group %d prefix \"selene-in-deny \" drop", LogGroupDeny)
	w("  }")

	w("  chain forward {")
	w("    type filter hook forward priority filter; policy drop;")
	w("    ct state established,related accept")
	w("    ct state invalid drop")
	w("    iifname \"%s\" oifname \"%s\" jump dev_out", c.DevIf, c.UplinkIf)
	w("    iifname \"%s\" oifname \"%s\" jump published", c.MgmtIf, c.DevIf)
	w("  }")

	w("  chain published {")
	w("  }")

	w("  chain dev_out {")
	// Identidad: solo (MAC . IP) habilitados. Todo lo demás se rechaza y se
	// registra, para que un cliente pendiente aparezca en el registro.
	w("    ether saddr . ip saddr != @enabled log group %d prefix \"selene-deny \" drop", LogGroupDeny)
	// Cliente: bloqueos.
	emit := func(d setDef, verdict string) {
		w("    ip saddr . ip daddr @%s %s", d.plain(), verdict)
		w("    ip saddr . ip daddr . meta l4proto . th dport @%s %s", d.ported(), verdict)
		w("    ip saddr @%s ip daddr != @nonpublic4 %s", d.all(), verdict)
	}
	deny := fmt.Sprintf("log group %d prefix \"selene-deny \" drop", LogGroupDeny)
	emit(setDef{"c", "block"}, deny)
	w("    ip saddr . ip daddr @allowed4 jump ok")
	emit(setDef{"c", "allow"}, "jump ok")
	emit(setDef{"t", "block"}, deny)
	emit(setDef{"t", "allow"}, "jump ok")
	w("    log group %d prefix \"selene-deny \" drop", LogGroupDeny)
	w("  }")
	w("}")

	w("table ip %s {", NatTable)
	w("  chain prerouting {")
	w("    type nat hook prerouting priority dstnat;")
	w("  }")
	w("  chain postrouting {")
	w("    type nat hook postrouting priority srcnat;")
	w("    oifname \"%s\" masquerade", c.UplinkIf)
	w("  }")
	w("}")
	return b.String(), nil
}

type Client struct {
	MAC      string
	IP       netip.Addr
	Enabled  bool
	Client   []policy.Rule // reglas del cliente
	Template []policy.Rule // reglas de sus plantillas
}

type Published struct {
	Proto      string // tcp | udp
	HostPort   uint16 // puerto en la IP de gestión de Macgtw
	ClientIP   netip.Addr
	ClientPort uint16
	Enabled    bool
}

type State struct {
	Clients   []Client
	Published []Published
}

// Sync devuelve la transacción que deja el firewall en el estado pedido sin
// tocar el set dinámico. Las reglas de dominio no intervienen: las resuelve
// el DNS. Una regla IP/CIDR IPv6 es un error (el gateway es solo IPv4).
func Sync(c Config, st State) (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }

	w("flush set inet %s enabled", Table)
	for _, d := range setDefs {
		w("flush set inet %s %s", Table, d.plain())
		w("flush set inet %s %s", Table, d.ported())
		w("flush set inet %s %s", Table, d.all())
	}
	w("flush chain inet %s published", Table)
	w("flush chain ip %s prerouting", NatTable)

	clients := append([]Client(nil), st.Clients...)
	sort.Slice(clients, func(i, j int) bool { return clients[i].IP.Less(clients[j].IP) })
	seenIP := map[netip.Addr]string{}
	for _, cl := range clients {
		if !cl.Enabled {
			continue
		}
		if !cl.IP.Is4() {
			return "", fmt.Errorf("cliente %s: solo IPv4", cl.MAC)
		}
		if !macRe.MatchString(cl.MAC) {
			return "", fmt.Errorf("MAC inválida %q", cl.MAC)
		}
		if other, dup := seenIP[cl.IP]; dup {
			return "", fmt.Errorf("IP %v duplicada entre %s y %s", cl.IP, other, cl.MAC)
		}
		seenIP[cl.IP] = cl.MAC
		w("add element inet %s enabled { %s . %s }", Table, strings.ToLower(cl.MAC), cl.IP)
		if err := writeRules(w, cl, "c", cl.Client); err != nil {
			return "", err
		}
		if err := writeRules(w, cl, "t", cl.Template); err != nil {
			return "", err
		}
	}

	for _, p := range st.Published {
		if !p.Enabled {
			continue
		}
		if p.Proto != "tcp" && p.Proto != "udp" {
			return "", fmt.Errorf("proto inválido %q", p.Proto)
		}
		if p.HostPort == 0 || p.ClientPort == 0 || !p.ClientIP.Is4() {
			return "", fmt.Errorf("puerto publicado inválido: %+v", p)
		}
		src := addrList(c.AdminSrc)
		w("add rule ip %s prerouting iifname \"%s\" ip saddr { %s } %s dport %d dnat to %s:%d",
			NatTable, c.MgmtIf, src, p.Proto, p.HostPort, p.ClientIP, p.ClientPort)
		w("add rule inet %s published ip saddr { %s } ip daddr %s %s dport %d ct state new jump ok",
			Table, src, p.ClientIP, p.Proto, p.ClientPort)
	}
	return b.String(), nil
}

var macRe = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)

func writeRules(w func(string, ...any), cl Client, lvl string, rules []policy.Rule) error {
	for _, r := range rules {
		n, err := r.Normalize()
		if err != nil {
			return err
		}
		if n.Kind == policy.KindDomain && n.Pattern != policy.AnyPattern {
			continue // lo resuelve el DNS
		}
		d := setDef{lvl, string(n.Action)}
		if n.Kind == policy.KindDomain { // "**"
			if n.Proto != "" {
				return fmt.Errorf("regla %d: '**' con protocolo/puerto no está soportada", n.ID)
			}
			w("add element inet %s %s { %s }", Table, d.all(), cl.IP)
			continue
		}
		var dst netip.Prefix
		if n.Kind == policy.KindIP {
			a := netip.MustParseAddr(n.Pattern)
			dst = netip.PrefixFrom(a, a.BitLen())
		} else {
			dst = netip.MustParsePrefix(n.Pattern)
		}
		if !dst.Addr().Is4() {
			return fmt.Errorf("regla %d: solo IPv4 (%s)", n.ID, n.Pattern)
		}
		if n.Proto == "" {
			w("add element inet %s %s { %s . %s }", Table, d.plain(), cl.IP, dst)
			continue
		}
		proto := map[string]int{"tcp": 6, "udp": 17}[n.Proto]
		ports := "1-65535"
		if n.Port != 0 {
			ports = fmt.Sprint(n.Port)
		}
		w("add element inet %s %s { %s . %s . %d . %s }", Table, d.ported(), cl.IP, dst, proto, ports)
	}
	return nil
}

// BootSkeleton es el ruleset mínimo que se carga al arrancar, antes de que
// selened esté en marcha: descarta todo lo que se intente reenviar. Base lo
// reemplaza de forma atómica (declara, borra y redefine la misma tabla), así
// que no hay un instante sin reglas. Evita que, con ip_forward activo desde el
// arranque, los clientes pasen sin filtro durante el inicio.
func BootSkeleton() string {
	return fmt.Sprintf(`# Generado por "selened gen nft-boot". Se carga antes de la red (servicio nftables).
# selened lo reemplaza por el firewall completo al arrancar.
table inet %s {
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
}
`, Table)
}
