package daemon

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"

	"selene/internal/config"
)

// Finding es un resultado de la comprobación del entorno.
type Finding struct {
	Level string // "ok" | "warn" | "error"
	Msg   string
}

// Probe abstrae lo que Check pregunta al sistema, para poder probarlo.
type Probe interface {
	IfaceAddrs(name string) ([]netip.Prefix, error)
	LookPath(bin string) error
	ReadFile(path string) (string, error)
	IsDir(path string) bool
}

type sysProbe struct{}

func (sysProbe) IfaceAddrs(name string) ([]netip.Prefix, error) {
	ifc, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := ifc.Addrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p)
		}
	}
	return out, nil
}

func (sysProbe) LookPath(bin string) error { _, err := exec.LookPath(bin); return err }
func (sysProbe) ReadFile(p string) (string, error) {
	b, err := os.ReadFile(p)
	return string(b), err
}
func (sysProbe) IsDir(p string) bool { fi, err := os.Stat(p); return err == nil && fi.IsDir() }

// SystemProbe consulta el sistema real.
func SystemProbe() Probe { return sysProbe{} }

// Check verifica que el entorno permita arrancar selened. La configuración ya
// se validó al cargarla; aquí se mira lo que depende de la máquina.
func Check(cfg config.Config, p Probe) []Finding {
	var out []Finding
	add := func(level, f string, a ...any) { out = append(out, Finding{level, fmt.Sprintf(f, a...)}) }

	gw, _, err := cfg.GatewayPrefix()
	if err != nil {
		add("error", "network.gateway: %v", err)
		return out
	}
	for _, c := range []struct{ role, name string }{
		{"desarrollo", cfg.Network.DevIf}, {"salida", cfg.Network.UplinkIf}, {"gestión", cfg.Network.MgmtIf},
	} {
		addrs, err := p.IfaceAddrs(c.name)
		if err != nil {
			add("error", "la interfaz de %s %q no existe (network.%s_if)", c.role, c.name, map[string]string{"desarrollo": "dev", "salida": "uplink", "gestión": "mgmt"}[c.role])
			continue
		}
		add("ok", "interfaz de %s %s presente", c.role, c.name)
		if c.name == cfg.Network.MgmtIf {
			_, port, _ := net.SplitHostPort(cfg.Web.Listen)
			for _, a := range addrs {
				if a.Addr().Is4() && !a.Addr().IsLoopback() {
					add("ok", "la UI atenderá en https://%s:%s (red de gestión %s)", a.Addr(), port, c.name)
				}
			}
		}
		if c.name == cfg.Network.DevIf {
			has := false
			for _, a := range addrs {
				if a.Addr() == gw {
					has = true
				}
			}
			if !has {
				add("error", "la interfaz %s no tiene la IP de Macgtw %s (network.gateway): configúrala en /etc/network/interfaces", c.name, gw)
			} else {
				add("ok", "%s tiene la IP %s", c.name, gw)
			}
		}
	}
	for _, bin := range []string{"nft", "conntrack"} {
		if err := p.LookPath(bin); err != nil {
			add("error", "falta %q en el PATH (apk add nftables conntrack-tools)", bin)
		} else {
			add("ok", "%s disponible", bin)
		}
	}
	if v, err := p.ReadFile("/proc/sys/net/ipv4/ip_forward"); err != nil || strings.TrimSpace(v) != "1" {
		add("error", "net.ipv4.ip_forward no está en 1: Macgtw no puede enrutar (sysctl -w net.ipv4.ip_forward=1; el instalador lo deja en /etc/sysctl.d/selene.conf)")
	} else {
		add("ok", "ip_forward activo")
	}
	if cfg.Sync.HostDir != "" {
		if !p.IsDir(cfg.Sync.HostDir) {
			add("warn", "sync.host_dir %s no existe o no es un directorio: la sincronización con el host no funcionará hasta montarlo", cfg.Sync.HostDir)
		} else {
			add("ok", "sync.host_dir %s presente", cfg.Sync.HostDir)
		}
	}
	return out
}

// HasErrors dice si algún hallazgo impide arrancar.
func HasErrors(fs []Finding) bool {
	for _, f := range fs {
		if f.Level == "error" {
			return true
		}
	}
	return false
}
