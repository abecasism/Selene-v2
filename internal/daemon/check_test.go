package daemon

import (
	"errors"
	"net/netip"
	"strings"
	"testing"

	"selene/internal/config"
)

type fakeProbe struct {
	ifaces map[string][]string
	bins   map[string]bool
	files  map[string]string
	dirs   map[string]bool
}

func (f fakeProbe) IfaceAddrs(n string) ([]netip.Prefix, error) {
	as, ok := f.ifaces[n]
	if !ok {
		return nil, errors.New("no existe")
	}
	var out []netip.Prefix
	for _, a := range as {
		out = append(out, netip.MustParsePrefix(a))
	}
	return out, nil
}
func (f fakeProbe) LookPath(b string) error {
	if f.bins[b] {
		return nil
	}
	return errors.New("no está")
}
func (f fakeProbe) ReadFile(p string) (string, error) {
	if v, ok := f.files[p]; ok {
		return v, nil
	}
	return "", errors.New("no existe")
}
func (f fakeProbe) IsDir(p string) bool { return f.dirs[p] }

func goodProbe() fakeProbe {
	return fakeProbe{
		ifaces: map[string][]string{"eth0": {"10.0.2.15/24"}, "eth1": {"192.168.128.254/24"}, "eth2": {"10.90.0.16/24"}},
		bins:   map[string]bool{"nft": true, "conntrack": true},
		files:  map[string]string{"/proc/sys/net/ipv4/ip_forward": "1\n"},
	}
}

func errs(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		if f.Level == "error" {
			out = append(out, f.Msg)
		}
	}
	return out
}

func TestCheckHealthy(t *testing.T) {
	fs := Check(config.Default(), goodProbe())
	if HasErrors(fs) {
		t.Fatalf("un entorno sano no debe dar errores: %v", errs(fs))
	}
}

func TestCheckFindsEachProblem(t *testing.T) {
	cfg := config.Default()
	mut := func(f func(*fakeProbe)) fakeProbe { p := goodProbe(); f(&p); return p }
	cases := map[string]struct {
		p    fakeProbe
		want string
	}{
		"falta la interfaz de desarrollo": {mut(func(p *fakeProbe) { delete(p.ifaces, "eth1") }), "eth1"},
		"falta la de salida":              {mut(func(p *fakeProbe) { delete(p.ifaces, "eth0") }), "eth0"},
		"falta la de gestión":             {mut(func(p *fakeProbe) { delete(p.ifaces, "eth2") }), "eth2"},
		"sin la IP de Macgtw":             {mut(func(p *fakeProbe) { p.ifaces["eth1"] = []string{"192.168.128.1/24"} }), "192.168.128.254"},
		"sin nft":                         {mut(func(p *fakeProbe) { p.bins["nft"] = false }), "nft"},
		"sin conntrack":                   {mut(func(p *fakeProbe) { p.bins["conntrack"] = false }), "conntrack"},
		"sin ip_forward":                  {mut(func(p *fakeProbe) { p.files["/proc/sys/net/ipv4/ip_forward"] = "0\n" }), "ip_forward"},
		"ip_forward ilegible":             {mut(func(p *fakeProbe) { delete(p.files, "/proc/sys/net/ipv4/ip_forward") }), "ip_forward"},
	}
	for name, c := range cases {
		es := errs(Check(cfg, c.p))
		if len(es) == 0 || !strings.Contains(strings.Join(es, "|"), c.want) {
			t.Errorf("%s: debe dar un error que mencione %q, got %v", name, c.want, es)
		}
	}
}

func TestCheckHostDirIsOnlyAWarning(t *testing.T) {
	cfg := config.Default()
	cfg.Sync.HostDir = "/mnt/host"
	fs := Check(cfg, goodProbe()) // no existe
	if HasErrors(fs) {
		t.Fatal("una carpeta del host sin montar no debe impedir arrancar")
	}
	warned := false
	for _, f := range fs {
		if f.Level == "warn" && strings.Contains(f.Msg, "/mnt/host") {
			warned = true
		}
	}
	if !warned {
		t.Error("debe avisar")
	}
	p := goodProbe()
	p.dirs = map[string]bool{"/mnt/host": true}
	for _, f := range Check(cfg, p) {
		if f.Level == "warn" {
			t.Errorf("montada no debe avisar: %v", f)
		}
	}
}
