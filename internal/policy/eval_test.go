package policy

import (
	"net/netip"
	"testing"
)

func dom(a Action, p string) Rule { return Rule{Action: a, Kind: KindDomain, Pattern: p} }
func ip(a Action, p string) Rule  { return Rule{Action: a, Kind: KindIP, Pattern: p} }
func cidr(a Action, p string) Rule {
	return Rule{Action: a, Kind: KindCIDR, Pattern: p}
}

func mustPolicy(t *testing.T, enabled bool, client, tpl []Rule) *Policy {
	t.Helper()
	p, err := New(enabled, client, tpl)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestDecide(t *testing.T) {
	tests := []struct {
		name    string
		enabled bool
		client  []Rule
		tpl     []Rule
		q       Query
		allowed bool
		level   Level
	}{
		{"sin reglas, default deny", true, nil, nil, Query{Domain: "google.com"}, false, LevelDefault},
		{"deshabilitado bloquea aunque haya allow", false, []Rule{dom(Allow, "**")}, nil, Query{Domain: "google.com"}, false, LevelDisabled},
		{"allow exacto", true, []Rule{dom(Allow, "www.google.com")}, nil, Query{Domain: "WWW.Google.com."}, true, LevelClient},
		{"exacto no cubre subdominio", true, []Rule{dom(Allow, "google.com")}, nil, Query{Domain: "www.google.com"}, false, LevelDefault},
		{"comodín subdominio cubre profundo", true, []Rule{dom(Allow, "*.google.com")}, nil, Query{Domain: "a.b.google.com"}, true, LevelClient},
		{"comodín subdominio no cubre apex", true, []Rule{dom(Allow, "*.google.com")}, nil, Query{Domain: "google.com"}, false, LevelDefault},
		{"no confunde sufijo parcial", true, []Rule{dom(Allow, "*.google.com")}, nil, Query{Domain: "evilgoogle.com"}, false, LevelDefault},
		{"** permite dominio", true, []Rule{dom(Allow, "**")}, nil, Query{Domain: "example.org"}, true, LevelClient},
		{"** permite IP pública", true, []Rule{dom(Allow, "**")}, nil, Query{IP: addr("8.8.8.8")}, true, LevelClient},
		{"** no incluye LAN", true, []Rule{dom(Allow, "**")}, nil, Query{IP: addr("192.168.1.10")}, false, LevelDefault},
		{"** no incluye host de VirtualBox NAT", true, []Rule{dom(Allow, "**")}, nil, Query{IP: addr("10.0.2.2")}, false, LevelDefault},
		{"** no incluye dominio que resuelve a privada", true, []Rule{dom(Allow, "**")}, nil, Query{Domain: "x.com", IP: addr("10.1.2.3")}, false, LevelDefault},
		{"** no incluye CGNAT ni loopback", true, []Rule{dom(Allow, "**")}, nil, Query{IP: addr("100.64.1.1")}, false, LevelDefault},
		{"LAN con CIDR explícito", true, []Rule{cidr(Allow, "192.168.1.0/24")}, nil, Query{IP: addr("192.168.1.10")}, true, LevelClient},
		{"ip mapeada v4 en v6", true, []Rule{ip(Allow, "1.2.3.4")}, nil, Query{IP: addr("::ffff:1.2.3.4")}, true, LevelClient},
		{"allow ** + block dominio mismo nivel: gana block", true, []Rule{dom(Allow, "**"), dom(Block, "*.facebook.com")}, nil, Query{Domain: "www.facebook.com"}, false, LevelClient},
		{"cliente allow gana a plantilla block", true, []Rule{dom(Allow, "google.com")}, []Rule{dom(Block, "google.com")}, Query{Domain: "google.com"}, true, LevelClient},
		{"cliente block gana a plantilla allow", true, []Rule{dom(Block, "google.com")}, []Rule{dom(Allow, "**")}, Query{Domain: "google.com"}, false, LevelClient},
		{"plantilla mismo nivel: block gana", true, nil, []Rule{dom(Allow, "**"), dom(Block, "google.com")}, Query{Domain: "google.com"}, false, LevelTemplate},
		{"plantilla allow", true, nil, []Rule{dom(Allow, "github.com")}, Query{Domain: "github.com"}, true, LevelTemplate},
		{"regla cliente que no coincide cae a plantilla", true, []Rule{dom(Block, "a.com")}, []Rule{dom(Allow, "b.com")}, Query{Domain: "b.com"}, true, LevelTemplate},
		{"regla de dominio explica conexión con dominio+IP", true, []Rule{dom(Allow, "github.com")}, nil, Query{Domain: "github.com", IP: addr("140.82.112.3")}, true, LevelClient},
		{"regla de IP no aplica a consulta solo dominio", true, []Rule{ip(Allow, "1.2.3.4")}, nil, Query{Domain: "x.com"}, false, LevelDefault},
		{"puerto: coincide", true, []Rule{{Action: Allow, Kind: KindDomain, Pattern: "git.x.com", Proto: "tcp", Port: 22}}, nil, Query{Domain: "git.x.com", Proto: "tcp", Port: 22}, true, LevelClient},
		{"puerto: otro puerto no coincide", true, []Rule{{Action: Allow, Kind: KindDomain, Pattern: "git.x.com", Proto: "tcp", Port: 22}}, nil, Query{Domain: "git.x.com", Proto: "tcp", Port: 443}, false, LevelDefault},
		{"puerto: allow con puerto y consulta DNS sin puerto, permite", true, []Rule{{Action: Allow, Kind: KindDomain, Pattern: "git.x.com", Proto: "tcp", Port: 22}}, nil, Query{Domain: "git.x.com"}, true, LevelClient},
		{"puerto: block con puerto no bloquea consulta DNS", true, []Rule{dom(Allow, "x.com"), {Action: Block, Kind: KindDomain, Pattern: "x.com", Proto: "tcp", Port: 25}}, nil, Query{Domain: "x.com"}, true, LevelClient},
		{"puerto: block con puerto bloquea ese puerto", true, []Rule{dom(Allow, "x.com"), {Action: Block, Kind: KindDomain, Pattern: "x.com", Proto: "tcp", Port: 25}}, nil, Query{Domain: "x.com", Proto: "tcp", Port: 25}, false, LevelClient},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := mustPolicy(t, tc.enabled, tc.client, tc.tpl).Decide(tc.q)
			if d.Allowed != tc.allowed || d.Level != tc.level {
				t.Fatalf("got allowed=%v level=%s, want allowed=%v level=%s", d.Allowed, d.Level, tc.allowed, tc.level)
			}
			if (d.Level == LevelClient || d.Level == LevelTemplate) != (d.Rule != nil) {
				t.Fatalf("Rule inconsistente con el nivel: %+v", d)
			}
		})
	}
}

func TestNormalizeRejects(t *testing.T) {
	bad := []Rule{
		{Action: "x", Kind: KindDomain, Pattern: "a.com"},
		{Action: Allow, Kind: "x", Pattern: "a.com"},
		dom(Allow, ""),
		dom(Allow, "a..com"),
		dom(Allow, "a.*.com"),
		dom(Allow, "*"),
		dom(Allow, "*.*.com"),
		dom(Allow, "ñandú.com"),
		ip(Allow, "300.1.1.1"),
		cidr(Allow, "10.0.0.0/33"),
		{Action: Allow, Kind: KindDomain, Pattern: "a.com", Proto: "icmp"},
		{Action: Allow, Kind: KindDomain, Pattern: "a.com", Port: 80},
	}
	for _, r := range bad {
		if _, err := r.Normalize(); err == nil {
			t.Errorf("debería rechazar %+v", r)
		}
	}
}

func TestNormalizeCanonical(t *testing.T) {
	r, err := cidr(Allow, "192.168.1.77/24").Normalize()
	if err != nil || r.Pattern != "192.168.1.0/24" {
		t.Fatalf("got %+v %v", r, err)
	}
	r, err = dom(Allow, " WWW.Example.COM. ").Normalize()
	if err != nil || r.Pattern != "www.example.com" {
		t.Fatalf("got %+v %v", r, err)
	}
}

// NonPublicV4 (usada por nftables) y IsPublic (usada por el DNS) no pueden
// divergir. Se prueba cada /16 del espacio IPv4 con dos direcciones.
func TestNonPublicV4MatchesIsPublic(t *testing.T) {
	in := func(a netip.Addr) bool {
		for _, p := range NonPublicV4 {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	for x := 0; x < 256; x++ {
		for y := 0; y < 256; y++ {
			for _, z := range []byte{0, 200} {
				a := netip.AddrFrom4([4]byte{byte(x), byte(y), z, 1})
				if IsPublic(a) == in(a) {
					t.Fatalf("%v: IsPublic=%v pero en NonPublicV4=%v", a, IsPublic(a), in(a))
				}
			}
		}
	}
}
