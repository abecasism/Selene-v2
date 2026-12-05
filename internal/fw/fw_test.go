package fw

import (
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"selene/internal/policy"
)

var cfg = Config{
	DevIf: "eth1", UplinkIf: "eth0", MgmtIf: "eth2",
	AdminSrc: []netip.Prefix{netip.MustParsePrefix("10.90.0.0/24")},
	AdminTCP: []uint16{22, 8443},
}

func rule(a policy.Action, k policy.Kind, p string) policy.Rule {
	return policy.Rule{Action: a, Kind: k, Pattern: p}
}

func sampleState() State {
	return State{
		Clients: []Client{
			{MAC: "AA:BB:CC:DD:EE:01", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true,
				Client: []policy.Rule{
					rule(policy.Allow, policy.KindDomain, "**"),
					rule(policy.Block, policy.KindCIDR, "203.0.113.0/24"),
					{Action: policy.Allow, Kind: policy.KindIP, Pattern: "192.168.1.5", Proto: "tcp", Port: 22},
					{Action: policy.Block, Kind: policy.KindIP, Pattern: "198.51.100.7", Proto: "udp"},
					rule(policy.Allow, policy.KindDomain, "github.com"), // no entra a nft
				},
				Template: []policy.Rule{rule(policy.Allow, policy.KindIP, "8.8.8.8")}},
			{MAC: "aa:bb:cc:dd:ee:02", IP: netip.MustParseAddr("192.168.128.2"), Enabled: false,
				Client: []policy.Rule{rule(policy.Allow, policy.KindDomain, "**")}},
		},
		Published: []Published{
			{Proto: "tcp", HostPort: 8080, ClientIP: netip.MustParseAddr("192.168.128.1"), ClientPort: 3000, Enabled: true},
			{Proto: "tcp", HostPort: 9090, ClientIP: netip.MustParseAddr("192.168.128.1"), ClientPort: 9000, Enabled: false},
		},
	}
}

func TestSyncContent(t *testing.T) {
	s, err := Sync(cfg, sampleState())
	if err != nil {
		t.Fatal(err)
	}
	must := []string{
		"add element inet selene enabled { aa:bb:cc:dd:ee:01 . 192.168.128.1 }",
		"add element inet selene allow_all_c { 192.168.128.1 }",
		"add element inet selene block_c { 192.168.128.1 . 203.0.113.0/24 }",
		"add element inet selene allow_c_p { 192.168.128.1 . 192.168.1.5/32 . 6 . 22 }",
		"add element inet selene block_c_p { 192.168.128.1 . 198.51.100.7/32 . 17 . 1-65535 }",
		"add element inet selene allow_t { 192.168.128.1 . 8.8.8.8/32 }",
		"dnat to 192.168.128.1:3000",
	}
	for _, m := range must {
		if !strings.Contains(s, m) {
			t.Errorf("falta %q en:\n%s", m, s)
		}
	}
	for _, bad := range []string{"aa:bb:cc:dd:ee:02", "github.com", "9090", "allowed4"} {
		if strings.Contains(s, bad) {
			t.Errorf("no debería contener %q", bad)
		}
	}
}

func TestSyncRejects(t *testing.T) {
	c := func(r policy.Rule) State {
		return State{Clients: []Client{{MAC: "aa:bb:cc:dd:ee:01", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true, Client: []policy.Rule{r}}}}
	}
	bad := map[string]State{
		"ipv6":          c(rule(policy.Allow, policy.KindIP, "2001:db8::1")),
		"** con puerto": c(policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "**", Proto: "tcp", Port: 80}),
		"mac mala":      {Clients: []Client{{MAC: "xx", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true}}},
		"ip duplicada": {Clients: []Client{
			{MAC: "aa:bb:cc:dd:ee:01", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true},
			{MAC: "aa:bb:cc:dd:ee:02", IP: netip.MustParseAddr("192.168.128.1"), Enabled: true}}},
	}
	for name, st := range bad {
		if _, err := Sync(cfg, st); err == nil {
			t.Errorf("%s: debería fallar", name)
		}
	}
}

func TestSyncDeterministic(t *testing.T) {
	first, _ := Sync(cfg, sampleState())
	for i := 0; i < 20; i++ {
		if again, _ := Sync(cfg, sampleState()); again != first {
			t.Fatal("la salida de Sync no es determinista")
		}
	}
}

func TestConfigValidation(t *testing.T) {
	for name, c := range map[string]Config{
		"iface repetida":    {DevIf: "a", UplinkIf: "a", MgmtIf: "b", AdminSrc: cfg.AdminSrc},
		"iface con espacio": {DevIf: "a b", UplinkIf: "c", MgmtIf: "d", AdminSrc: cfg.AdminSrc},
		"sin admin":         {DevIf: "a", UplinkIf: "b", MgmtIf: "c"},
	} {
		if _, err := Base(c); err == nil {
			t.Errorf("%s: debería fallar", name)
		}
	}
}

// Prueba de integración contra un nft real. Se activa con
// SELENE_NFT_SSH=<host> (ej. macgtw-test): ejecuta `nft -c` allí, sin aplicar.
func TestNftCheckRemote(t *testing.T) {
	host := os.Getenv("SELENE_NFT_SSH")
	if host == "" {
		t.Skip("SELENE_NFT_SSH no definido")
	}
	base, err := Base(cfg)
	if err != nil {
		t.Fatal(err)
	}
	sync, err := Sync(cfg, sampleState())
	if err != nil {
		t.Fatal(err)
	}
	// Sync depende de que Base exista, así que se valida la secuencia
	// completa en una sola transacción de comprobación.
	for name, script := range map[string]string{"base": base, "base+sync": base + sync} {
		cmd := exec.Command("ssh", host, "nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}

func TestBootSkeleton(t *testing.T) {
	s := BootSkeleton()
	for _, must := range []string{"table inet selene", "hook forward", "policy drop"} {
		if !strings.Contains(s, must) {
			t.Errorf("falta %q:\n%s", must, s)
		}
	}
	// no debe abrir nada: ni aceptar ni tocar input/output (no debe cortar la administración)
	for _, bad := range []string{"accept", "hook input", "hook output", "masquerade"} {
		if strings.Contains(s, bad) {
			t.Errorf("el esqueleto no debe contener %q", bad)
		}
	}
}

// El esqueleto debe poder ser reemplazado atómicamente por la base real: se
// valida con un nft real que cargar Base() sobre el esqueleto es una única
// transacción válida.
func TestBootSkeletonIsReplacedByBase(t *testing.T) {
	host := os.Getenv("SELENE_NFT_SSH")
	if host == "" {
		t.Skip("SELENE_NFT_SSH no definido")
	}
	base, err := Base(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for name, script := range map[string]string{
		"esqueleto solo":        BootSkeleton(),
		"esqueleto + base":      BootSkeleton() + base,
		"esqueleto + base+sync": func() string { s, _ := Sync(cfg, sampleState()); return BootSkeleton() + base + s }(),
	} {
		cmd := exec.Command("ssh", host, "nft", "-c", "-f", "-")
		cmd.Stdin = strings.NewReader(script)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v\n%s", name, err, out)
		}
	}
}
