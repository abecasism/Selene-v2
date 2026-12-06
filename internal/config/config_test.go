package config

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "selene.toml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsAreValidAndHostOnlyIsAdmin(t *testing.T) {
	c := Default()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	ps, _ := c.AdminPrefixes()
	if len(ps) != 1 || ps[0].String() != "192.168.56.1/32" {
		t.Fatalf("admin por defecto: %v", ps)
	}
}

func TestMissingFileOptional(t *testing.T) {
	if _, err := Load("/no/existe.toml", true); err != nil {
		t.Fatalf("opcional debe usar defaults: %v", err)
	}
	if _, err := Load("/no/existe.toml", false); err == nil {
		t.Fatal("no opcional debe fallar")
	}
}

func TestPartialOverride(t *testing.T) {
	c, err := Load(write(t, "[admin]\nsources = [\"10.90.0.0/24\"]\n[dns]\nupstream = [\"1.1.1.1:53\"]\n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Admin.Sources[0] != "10.90.0.0/24" || c.DNS.Upstream[0] != "1.1.1.1:53" {
		t.Fatalf("%+v", c)
	}
	if c.Network.DevIf != "eth1" || c.Admin.TCP[0] != 22 {
		t.Fatalf("lo no mencionado debe conservar el default: %+v", c)
	}
}

func TestRejects(t *testing.T) {
	bad := map[string]string{
		"clave desconocida":     "[admin]\nsorces = [\"1.2.3.4\"]\n",
		"admin demasiado ancho": "[admin]\nsources = [\"10.0.0.0/8\"]\n",
		"admin vacío":           "[admin]\nsources = []\n",
		"rango fuera de red":    "[dhcp]\nrange_start = \"10.0.0.1\"\n",
		"gateway en el rango":   "[network]\ngateway = \"192.168.128.100/24\"\n",
		"gateway sin prefijo":   "[network]\ngateway = \"192.168.128.254\"\n",
		"rango invertido":       "[dhcp]\nrange_start = \"192.168.128.50\"\nrange_end = \"192.168.128.10\"\n",
		"retención cero":        "[log]\nretention_days = 0\n",
	}
	for name, body := range bad {
		if _, err := Load(write(t, body), false); err == nil {
			t.Errorf("%s: debería fallar", name)
		}
	}
}

func TestDnsmasqGenerated(t *testing.T) {
	c := Default()
	c.Network.Gateway = "192.168.128.254/24"
	out, err := c.Dnsmasq()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"interface=eth1",
		"dhcp-range=192.168.128.1,192.168.128.200,255.255.255.0,12h",
		"dhcp-option=option:router,192.168.128.254",
		"dhcp-option=option:dns-server,192.168.128.254",
		"port=0",
		"dhcp-scriptuser=selene",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("falta %q en:\n%s", want, out)
		}
	}
	if strings.Contains(out, "user=root") {
		t.Error("el hook no debe correr como root")
	}
	if m := maskOf(22); m != "255.255.252.0" {
		t.Errorf("máscara /22: %s", m)
	}
}

func TestAuthDisabledRequiresSingleAdminHost(t *testing.T) {
	ok := "[web]\nauth = false\n" // admin por defecto: 192.168.56.1/32
	c, err := Load(write(t, ok), false)
	if err != nil || c.Web.Auth {
		t.Fatalf("auth=false con el admin por defecto debe valer: %v auth=%v", err, c.Web.Auth)
	}
	if !Default().Web.Auth {
		t.Fatal("por defecto el login debe estar activado")
	}
	for name, body := range map[string]string{
		"red entera":      "[web]\nauth = false\n[admin]\nsources = [\"192.168.56.0/24\"]\n",
		"red y host":      "[web]\nauth = false\n[admin]\nsources = [\"192.168.56.1/32\", \"10.0.0.0/16\"]\n",
		"host inválido":   "[web]\nauth = false\nallowed_hosts = [\"a b\"]\n",
		"host con puerto": "[web]\nauth = false\nallowed_hosts = [\"macgtw:8443\"]\n",
		"host vacío":      "[web]\nauth = false\nallowed_hosts = [\"\"]\n",
	} {
		if _, err := Load(write(t, body), false); err == nil {
			t.Errorf("%s: debe rechazarse", name)
		}
	}
	// con el login activado una red sí vale (la contraseña protege)
	if _, err := Load(write(t, "[admin]\nsources = [\"192.168.56.0/24\"]\n"), false); err != nil {
		t.Errorf("con auth activada una red es válida: %v", err)
	}
	if _, err := Load(write(t, "[web]\nauth = false\nallowed_hosts = [\"macgtw.lab\", \"selene\"]\n"), false); err != nil {
		t.Errorf("nombres válidos: %v", err)
	}
}

// Valida la configuración generada con un dnsmasq real (dnsmasq --test): los
// nombres de opciones se adivinan fácil y un error deja a Macgtw sin DHCP.
// Se activa con SELENE_DNSMASQ_SSH=<host>.
func TestGeneratedDnsmasqIsAcceptedByRealDnsmasq(t *testing.T) {
	host := os.Getenv("SELENE_DNSMASQ_SSH")
	if host == "" {
		t.Skip("SELENE_DNSMASQ_SSH no definido")
	}
	for name, c := range map[string]Config{"por defecto": Default(), "otra red": func() Config {
		c := Default()
		c.Network.Gateway = "10.77.0.254/22"
		c.DHCP.RangeStart, c.DHCP.RangeEnd, c.DHCP.Lease = "10.77.0.10", "10.77.2.200", "30m"
		return c
	}()} {
		out, err := c.Dnsmasq()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("ssh", host, "cat > /tmp/selene-test-dnsmasq.conf && dnsmasq --test --conf-file=/tmp/selene-test-dnsmasq.conf; rc=$?; rm -f /tmp/selene-test-dnsmasq.conf; exit $rc")
		cmd.Stdin = strings.NewReader(out)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: dnsmasq rechaza la configuración generada: %v\n%s\n%s", name, err, b, out)
		}
	}
}

func TestSSHIdleSettings(t *testing.T) {
	d := Default()
	if d.SSH.TerminalIdleMinutes != 30 || d.SSH.IdleMinutes != 15 {
		t.Fatalf("defaults: %+v", d.SSH)
	}
	for name, body := range map[string]string{
		"terminal sin límite":   "[ssh]\nterminal_idle_minutes = 0\n",
		"conexión sin límite":   "[ssh]\nidle_minutes = 0\n",
		"ambos sin límite":      "[ssh]\nidle_minutes = 0\nterminal_idle_minutes = 0\n",
		"terminal de dos horas": "[ssh]\nterminal_idle_minutes = 120\n",
	} {
		if _, err := Load(write(t, body), false); err != nil {
			t.Errorf("%s: debe valer: %v", name, err)
		}
	}
	for name, body := range map[string]string{
		"terminal negativo": "[ssh]\nterminal_idle_minutes = -1\n",
		"conexión negativa": "[ssh]\nidle_minutes = -5\n",
	} {
		if _, err := Load(write(t, body), false); err == nil {
			t.Errorf("%s: debe rechazarse", name)
		}
	}
	if d.SSH.TerminalDetachedMinutes != 240 {
		t.Errorf("las sesiones de terminal sobreviven 4 h por defecto: %d", d.SSH.TerminalDetachedMinutes)
	}
	for body, ok := range map[string]bool{
		"[ssh]\nterminal_detached_minutes = 0\n":   true, // sin reenganche
		"[ssh]\nterminal_detached_minutes = 720\n": true,
		"[ssh]\nterminal_detached_minutes = -1\n":  false,
	} {
		if _, err := Load(write(t, body), false); (err == nil) != ok {
			t.Errorf("%q: err=%v, esperaba ok=%v", body, err, ok)
		}
	}
	c, _ := Load(write(t, "[ssh]\nterminal_idle_minutes = 0\n"), false)
	if c.SSH.TerminalIdleMinutes != 0 || c.SSH.IdleMinutes != 15 {
		t.Errorf("0 explícito debe conservarse sin tocar lo demás: %+v", c.SSH)
	}
}

func TestInterfacesStanza(t *testing.T) {
	out, err := Default().Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	want := "auto eth1\niface eth1 inet static\n\taddress 192.168.128.254\n\tnetmask 255.255.255.0\n"
	if out != want {
		t.Fatalf("got %q", out)
	}
	if strings.Contains(out, "gateway") {
		t.Error("la red de desarrollo no lleva puerta de enlace")
	}
	c := Default()
	c.Network.DevIf, c.Network.Gateway = "enp0s8", "10.77.0.254/22"
	c.DHCP.RangeStart, c.DHCP.RangeEnd = "10.77.0.10", "10.77.2.200"
	out, _ = c.Interfaces()
	if !strings.Contains(out, "iface enp0s8 inet static") || !strings.Contains(out, "netmask 255.255.252.0") {
		t.Fatalf("otra red: %q", out)
	}
}
