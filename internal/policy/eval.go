package policy

import (
	"net/netip"
	"strings"
)

// Level indica qué nivel produjo la decisión.
type Level string

const (
	LevelDisabled Level = "disabled" // cliente no habilitado
	LevelClient   Level = "client"
	LevelTemplate Level = "template"
	LevelDefault  Level = "default" // default-deny
)

// Query describe algo que un cliente intenta alcanzar. Puede traer dominio,
// IP o ambos (una conexión a una IP cuyo dominio se conoce por DNS/SNI).
// Proto "" y Port 0 significan "no especificado" (típico de una consulta DNS).
type Query struct {
	Domain string
	IP     netip.Addr
	Proto  string
	Port   uint16
}

type Decision struct {
	Allowed bool
	Level   Level
	Rule    *Rule // regla decisiva; nil en default y disabled
}

type compiled struct {
	rule   Rule
	prefix netip.Prefix // KindIP y KindCIDR
	domain string       // KindDomain sin comodín, o sufijo (sin "*.")
	suffix bool         // "*.dominio"
	any    bool         // "**"
}

// Policy es la política efectiva de un cliente.
type Policy struct {
	enabled  bool
	client   []compiled
	template []compiled
}

// New compila las reglas. Las de plantillas de un mismo cliente van juntas en
// template (mismo nivel). Devuelve error si alguna regla es inválida.
func New(enabled bool, client, template []Rule) (*Policy, error) {
	p := &Policy{enabled: enabled}
	var err error
	if p.client, err = compileAll(client); err != nil {
		return nil, err
	}
	if p.template, err = compileAll(template); err != nil {
		return nil, err
	}
	return p, nil
}

func compileAll(rs []Rule) ([]compiled, error) {
	out := make([]compiled, 0, len(rs))
	for _, r := range rs {
		n, err := r.Normalize()
		if err != nil {
			return nil, err
		}
		c := compiled{rule: n}
		switch n.Kind {
		case KindDomain:
			switch {
			case n.Pattern == AnyPattern:
				c.any = true
			case strings.HasPrefix(n.Pattern, "*."):
				c.suffix, c.domain = true, n.Pattern[2:]
			default:
				c.domain = n.Pattern
			}
		case KindIP:
			a, _ := netip.ParseAddr(n.Pattern)
			c.prefix = netip.PrefixFrom(a, a.BitLen())
		case KindCIDR:
			c.prefix = netip.MustParsePrefix(n.Pattern)
		}
		out = append(out, c)
	}
	return out, nil
}

// Decide aplica: cliente (block gana a allow), luego plantillas (igual),
// y si nada coincide, default-deny. Un cliente no habilitado siempre se bloquea.
func (p *Policy) Decide(q Query) Decision {
	if !p.enabled {
		return Decision{Level: LevelDisabled}
	}
	q.Domain = NormalizeDomain(q.Domain)
	q.IP = q.IP.Unmap()
	if d, ok := decideLevel(p.client, LevelClient, q); ok {
		return d
	}
	if d, ok := decideLevel(p.template, LevelTemplate, q); ok {
		return d
	}
	return Decision{Level: LevelDefault}
}

func decideLevel(cs []compiled, lvl Level, q Query) (Decision, bool) {
	var firstAllow *Rule
	for i := range cs {
		c := &cs[i]
		if !c.matches(q) {
			continue
		}
		if c.rule.Action == Block {
			return Decision{Level: lvl, Rule: &c.rule}, true
		}
		if firstAllow == nil {
			firstAllow = &c.rule
		}
	}
	if firstAllow != nil {
		return Decision{Allowed: true, Level: lvl, Rule: firstAllow}, true
	}
	return Decision{}, false
}

func (c *compiled) matches(q Query) bool {
	return c.matchesTarget(q) && c.matchesPort(q)
}

func (c *compiled) matchesTarget(q Query) bool {
	switch c.rule.Kind {
	case KindIP, KindCIDR:
		return q.IP.IsValid() && c.prefix.Contains(q.IP)
	}
	// KindDomain
	if c.any {
		// "**" = Internet pública: si hay IP debe ser pública (evita DNS
		// rebinding hacia host/LAN); debe haber al menos dominio o IP.
		if q.IP.IsValid() && !IsPublic(q.IP) {
			return false
		}
		return q.Domain != "" || q.IP.IsValid()
	}
	if q.Domain == "" {
		return false
	}
	if c.suffix {
		return strings.HasSuffix(q.Domain, "."+c.domain)
	}
	return q.Domain == c.domain
}

// Un campo no especificado en la consulta (DNS, sin puerto) solo satisface
// restricciones de reglas allow: la restricción real la aplica nftables al
// abrir la conexión. Una regla block con puerto no debe bloquear todo el
// dominio por una consulta DNS.
func (c *compiled) matchesPort(q Query) bool {
	r := c.rule
	if r.Proto != "" {
		if q.Proto == "" {
			if r.Action != Allow {
				return false
			}
		} else if q.Proto != r.Proto {
			return false
		}
	}
	if r.Port != 0 {
		if q.Port == 0 {
			if r.Action != Allow {
				return false
			}
		} else if q.Port != r.Port {
			return false
		}
	}
	return true
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), // reservado y broadcast
}

// IsPublic dice si una IP es alcanzable en Internet pública. Excluye
// loopback, privadas (RFC1918, ULA), link-local, multicast, CGNAT y
// reservadas. Cubre 10.0.2.2/10.0.2.3 de VirtualBox NAT (RFC1918).
func IsPublic(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		a.IsInterfaceLocalMulticast() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// NonPublicV4 lista los prefijos IPv4 que "**" nunca cubre. Es la fuente
// única: el generador de nftables la usa para su set `nonpublic4` y un test
// comprueba que coincide con IsPublic.
var NonPublicV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("224.0.0.0/3"), // multicast, reservado y broadcast
}
