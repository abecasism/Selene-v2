// Package config carga /etc/selene/selene.toml: todo lo que depende del
// entorno real y se define después de instalar. Los valores por defecto
// corresponden a VirtualBox (Host-Only 192.168.56.1/24, NAT con DNS 10.0.2.3).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const DefaultPath = "/etc/selene/selene.toml"

type Config struct {
	DB   string `toml:"db"`   // base SQLite
	Sock string `toml:"sock"` // socket de control de selened

	Network Network `toml:"network"`
	DHCP    DHCP    `toml:"dhcp"`
	Admin   Admin   `toml:"admin"`
	DNS     DNS     `toml:"dns"`
	Log     Log     `toml:"log"`
	Web     Web     `toml:"web"`
	SSH     SSH     `toml:"ssh"`
	Sync    Sync    `toml:"sync"`
}

type Sync struct {
	// HostDir es la carpeta compartida con el host (en VirtualBox, una Carpeta
	// Compartida montada en Macgtw). Vacío desactiva el lado "host" de la
	// sincronización. Todo lo que se sincroniza con el host queda dentro de ella.
	HostDir string `toml:"host_dir"`
	// StrictNames aplica al lado host las reglas de nombres de Windows y no
	// distingue mayúsculas (el host actual es Windows). Ponlo en false si el
	// host pasa a ser Linux.
	StrictNames bool `toml:"strict_names"`
}

type SSH struct {
	// Dir guarda la clave SSH de Selene (la pública se instala en los clientes).
	Dir string `toml:"dir"`
	// IdleMinutes: una conexión SSH sin uso se cierra pasado este tiempo
	// (mientras haya un terminal abierto no cuenta). 0 = nunca.
	IdleMinutes int `toml:"idle_minutes"`
	// TerminalIdleMinutes: una sesión de terminal sin actividad (ni teclas ni
	// salida del programa) se cierra pasado este tiempo. 0 = sin límite por
	// defecto; en la página del terminal se puede activar o quitar el límite
	// para esa sesión.
	TerminalIdleMinutes int `toml:"terminal_idle_minutes"`
	// TerminalDetachedMinutes: si la página del terminal se desconecta (pestaña
	// dormida por el navegador, cambio a otra página, corte de red), la sesión
	// sigue viva este tiempo y se reengancha al volver, con la salida que se
	// perdió. 0 = la sesión termina con el canal.
	TerminalDetachedMinutes int `toml:"terminal_detached_minutes"`
}

type Web struct {
	// Listen: dirección de escucha de la UI (HTTPS). El puerto debe estar en
	// admin.tcp o el firewall lo bloquearía.
	Listen string `toml:"listen"`
	// TLSDir: certificado y clave (se genera uno autofirmado si no existen).
	TLSDir string `toml:"tls_dir"`
	// MaxUploadMB: tamaño máximo de un archivo subido al navegador de archivos.
	MaxUploadMB int `toml:"max_upload_mb"`
	// MaxZipMB: tamaño máximo de un directorio que se puede descargar como zip.
	MaxZipMB int `toml:"max_zip_mb"`
	// Auth: si es false no se pide contraseña. Pensado para un ecosistema local
	// donde solo el host llega a la UI. Exige admin.sources de una sola IP y
	// solo atiende peticiones cuyo Host sea una IP (defensa contra DNS rebinding).
	Auth bool `toml:"auth"`
	// AllowedHosts: nombres de host adicionales aceptados cuando auth = false.
	AllowedHosts []string `toml:"allowed_hosts"`
}

type Network struct {
	DevIf    string `toml:"dev_if"`    // red de desarrollo (Internal Network)
	UplinkIf string `toml:"uplink_if"` // salida (NAT de VirtualBox)
	MgmtIf   string `toml:"mgmt_if"`   // gestión (Host-Only)
	// Gateway es la IP de Macgtw con prefijo en la red de desarrollo.
	Gateway string `toml:"gateway"`
}

type DHCP struct {
	RangeStart string `toml:"range_start"`
	RangeEnd   string `toml:"range_end"`
	Lease      string `toml:"lease"` // formato dnsmasq: 12h, 30m...
}

type Admin struct {
	// Sources: orígenes autorizados en la red de gestión. Por defecto solo
	// el host (VirtualBox le asigna 192.168.56.1 en Host-Only).
	Sources []string `toml:"sources"`
	// TCP: puertos de Macgtw abiertos a esos orígenes (UI y ssh).
	TCP []uint16 `toml:"tcp"`
}

type DNS struct {
	Upstream []string `toml:"upstream"`
}

type Log struct {
	RetentionDays int `toml:"retention_days"` // eventos más viejos se purgan
}

// Default devuelve la configuración por defecto.
func Default() Config {
	return Config{
		DB:   "/var/lib/selene/selene.db",
		Sock: "/run/selene/selene.sock",
		Network: Network{
			DevIf: "eth1", UplinkIf: "eth0", MgmtIf: "eth2",
			Gateway: "192.168.128.254/24",
		},
		DHCP:  DHCP{RangeStart: "192.168.128.1", RangeEnd: "192.168.128.200", Lease: "12h"},
		Admin: Admin{Sources: []string{"192.168.56.1/32"}, TCP: []uint16{22, 8443}},
		DNS:   DNS{Upstream: []string{"10.0.2.3:53"}},
		Log:   Log{RetentionDays: 30},
		Web:   Web{Listen: ":8443", TLSDir: "/var/lib/selene/tls", MaxUploadMB: 512, MaxZipMB: 4096, Auth: true},
		SSH:   SSH{Dir: "/var/lib/selene/ssh", IdleMinutes: 15, TerminalIdleMinutes: 30, TerminalDetachedMinutes: 240},
		Sync:  Sync{StrictNames: true},
	}
}

// Load lee path sobre los valores por defecto. Si path no existe se usan los
// defaults solo cuando optional es true. Las claves desconocidas son error
// (un typo en la configuración de seguridad no debe pasar en silencio).
func Load(path string, optional bool) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	if err != nil {
		if optional && errors.Is(err, os.ErrNotExist) {
			return c, c.Validate()
		}
		return c, err
	}
	d := toml.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		var se *toml.StrictMissingError
		if errors.As(err, &se) {
			return c, fmt.Errorf("%s: %s", path, se.String())
		}
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// GatewayPrefix devuelve la IP de Macgtw y su red.
func (c Config) GatewayPrefix() (netip.Addr, netip.Prefix, error) {
	p, err := netip.ParsePrefix(c.Network.Gateway)
	if err != nil {
		return netip.Addr{}, netip.Prefix{}, fmt.Errorf("network.gateway: %w", err)
	}
	return p.Addr(), p.Masked(), nil
}

func (c Config) AdminPrefixes() ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range c.Admin.Sources {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			// admite una IP suelta como /32
			a, err2 := netip.ParseAddr(s)
			if err2 != nil {
				return nil, fmt.Errorf("admin.sources %q: %w", s, err)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p)
	}
	return out, nil
}

func (c Config) Validate() error {
	gw, lan, err := c.GatewayPrefix()
	if err != nil {
		return err
	}
	if !gw.Is4() {
		return errors.New("network.gateway: solo IPv4")
	}
	for name, v := range map[string]string{"dhcp.range_start": c.DHCP.RangeStart, "dhcp.range_end": c.DHCP.RangeEnd} {
		a, err := netip.ParseAddr(v)
		if err != nil || !lan.Contains(a) {
			return fmt.Errorf("%s %q debe ser una IP dentro de %s", name, v, lan)
		}
		if a == gw {
			return fmt.Errorf("%s no puede ser la IP de Macgtw (%s)", name, gw)
		}
	}
	start, _ := netip.ParseAddr(c.DHCP.RangeStart)
	end, _ := netip.ParseAddr(c.DHCP.RangeEnd)
	if end.Less(start) {
		return errors.New("dhcp.range_end es menor que range_start")
	}
	if gw.Compare(start) >= 0 && gw.Compare(end) <= 0 {
		return fmt.Errorf("la IP de Macgtw (%s) cae dentro del rango DHCP", gw)
	}
	srcs, err := c.AdminPrefixes()
	if err != nil {
		return err
	}
	if len(srcs) == 0 {
		return errors.New("admin.sources vacío: nadie podría administrar Macgtw")
	}
	for _, p := range srcs {
		if !p.Addr().Is4() {
			return fmt.Errorf("admin.sources %s: solo IPv4", p)
		}
		if p.Bits() < 16 {
			return fmt.Errorf("admin.sources %s es demasiado amplio (mínimo /16)", p)
		}
	}
	if len(c.DNS.Upstream) == 0 {
		return errors.New("dns.upstream vacío")
	}
	if c.Log.RetentionDays < 1 {
		return errors.New("log.retention_days debe ser >= 1")
	}
	_, port, err := net.SplitHostPort(c.Web.Listen)
	if err != nil {
		return fmt.Errorf("web.listen: %w", err)
	}
	pn, err := strconv.ParseUint(port, 10, 16)
	if err != nil || pn == 0 {
		return fmt.Errorf("web.listen: puerto inválido %q", port)
	}
	if !slices.Contains(c.Admin.TCP, uint16(pn)) {
		return fmt.Errorf("web.listen usa el puerto %d, que no está en admin.tcp %v: el firewall bloquearía la UI", pn, c.Admin.TCP)
	}
	if !c.Web.Auth {
		// Sin contraseña, quien llegue a la UI la controla: el firewall debe
		// admitir un único origen, no una red.
		for _, p := range srcs {
			if p.Bits() != p.Addr().BitLen() {
				return fmt.Errorf("con web.auth = false, admin.sources debe ser una IP concreta (/32) y es %s: sin contraseña, toda la red podría controlar Selene", p)
			}
		}
	}
	for _, h := range c.Web.AllowedHosts {
		if strings.TrimSpace(h) == "" || strings.ContainsAny(h, " /\\:") {
			return fmt.Errorf("web.allowed_hosts: nombre de host inválido %q (sin puerto ni barras)", h)
		}
	}
	if c.SSH.IdleMinutes < 0 || c.SSH.TerminalIdleMinutes < 0 || c.SSH.TerminalDetachedMinutes < 0 || c.SSH.Dir == "" {
		return errors.New("ssh.dir es obligatorio; idle_minutes, terminal_idle_minutes y terminal_detached_minutes deben ser >= 0")
	}
	if c.Sync.HostDir != "" && !filepath.IsAbs(c.Sync.HostDir) {
		return errors.New("sync.host_dir debe ser una ruta absoluta")
	}
	if c.Web.MaxUploadMB < 1 || c.Web.MaxZipMB < 1 {
		return errors.New("web.max_upload_mb y web.max_zip_mb deben ser >= 1")
	}
	if c.DB == "" || c.Sock == "" {
		return errors.New("db y sock son obligatorios")
	}
	return nil
}

// Dnsmasq genera la configuración de dnsmasq (solo DHCP) a partir de c.
func (c Config) Dnsmasq() (string, error) {
	gw, net, err := c.GatewayPrefix()
	if err != nil {
		return "", err
	}
	m := maskOf(net.Bits())
	return fmt.Sprintf(`# Generado por "selened gen dnsmasq" desde selene.toml. No editar a mano.
# dnsmasq solo como DHCP de la red de desarrollo. El DNS lo sirve selened.
# El hook de leases corre como el usuario "selene" (no como root): así los
# archivos de la base de datos no quedan con dueño root.
port=0
dhcp-scriptuser=selene
interface=%s
bind-interfaces
dhcp-authoritative
dhcp-range=%s,%s,%s,%s
dhcp-option=option:router,%s
dhcp-option=option:dns-server,%s
dhcp-leasefile=/var/lib/misc/dnsmasq.leases
dhcp-script=/usr/local/bin/selene-dhcp-hook
log-dhcp
`, c.Network.DevIf, c.DHCP.RangeStart, c.DHCP.RangeEnd, m, c.DHCP.Lease, gw, gw), nil
}

func maskOf(bits int) string {
	var m [4]byte
	for i := 0; i < 4; i++ {
		n := min(max(bits-8*i, 0), 8)
		m[i] = byte(0xff << (8 - n))
	}
	return fmt.Sprintf("%d.%d.%d.%d", m[0], m[1], m[2], m[3])
}

// Interfaces genera la estanza de /etc/network/interfaces de la red de
// desarrollo: IP fija de Macgtw, sin puerta de enlace (los clientes salen por
// Macgtw, no al revés).
func (c Config) Interfaces() (string, error) {
	gw, lan, err := c.GatewayPrefix()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("auto %s\niface %s inet static\n\taddress %s\n\tnetmask %s\n", c.Network.DevIf, c.Network.DevIf, gw, maskOf(lan.Bits())), nil
}
