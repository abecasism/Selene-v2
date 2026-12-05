package daemon

import (
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"selene/internal/dnsd"
	"selene/internal/policy"
	"selene/internal/store"
)

// ipv4 arma una cabecera IPv4 mínima (+ 4 bytes de puertos si es tcp/udp).
func ipv4(src, dst string, proto byte, dport uint16) []byte {
	b := make([]byte, 24)
	b[0] = 0x45
	b[9] = proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	b[22], b[23] = byte(dport>>8), byte(dport)
	return b
}

func TestParsePacket(t *testing.T) {
	p, ok := parsePacket(ipv4("192.168.128.1", "1.2.3.4", 6, 443))
	if !ok || p.src.String() != "192.168.128.1" || p.dst.String() != "1.2.3.4" || p.proto != "tcp" || p.port != 443 {
		t.Fatalf("tcp: %+v %v", p, ok)
	}
	if p, _ := parsePacket(ipv4("10.0.0.1", "8.8.8.8", 17, 53)); p.proto != "udp" || p.port != 53 {
		t.Fatalf("udp: %+v", p)
	}
	if p, _ := parsePacket(ipv4("10.0.0.1", "8.8.8.8", 1, 0)); p.proto != "icmp" || p.port != 0 {
		t.Fatalf("icmp: %+v", p)
	}
	if p, _ := parsePacket(ipv4("10.0.0.1", "8.8.8.8", 47, 0)); p.proto != "ip47" {
		t.Fatalf("gre: %+v", p)
	}
	// IHL con opciones: los puertos están después de la cabecera extendida
	b := make([]byte, 32)
	copy(b, ipv4("10.0.0.1", "8.8.8.8", 6, 0))
	b[0] = 0x46 // IHL 6 = 24 bytes
	b[26], b[27] = 0x01, 0xbb
	if p, ok := parsePacket(b); !ok || p.port != 443 {
		t.Fatalf("con opciones: %+v %v", p, ok)
	}
	for name, bad := range map[string][]byte{
		"vacío":      nil,
		"truncado":   make([]byte, 10),
		"ipv6":       append([]byte{0x60}, make([]byte, 39)...),
		"ihl chico":  append([]byte{0x41}, make([]byte, 23)...),
		"ihl grande": append([]byte{0x4f}, make([]byte, 23)...),
	} {
		if _, ok := parsePacket(bad); ok {
			t.Errorf("%s: debería rechazarse", name)
		}
	}
	// TCP sin los 4 bytes de puertos: no debe fallar, solo sin puerto
	if p, ok := parsePacket(ipv4("10.0.0.1", "8.8.8.8", 6, 80)[:20]); !ok || p.port != 0 {
		t.Fatalf("tcp truncado: %+v %v", p, ok)
	}
}

func TestDedupe(t *testing.T) {
	d := newDedupe(10 * time.Second)
	t0 := time.Unix(1000, 0)
	if !d.first("a", t0) || d.first("a", t0.Add(5*time.Second)) {
		t.Fatal("la repetición dentro de la ventana debe filtrarse")
	}
	if !d.first("b", t0.Add(5*time.Second)) {
		t.Fatal("otra clave debe pasar")
	}
	if !d.first("a", t0.Add(11*time.Second)) {
		t.Fatal("fuera de la ventana debe pasar de nuevo")
	}
}

func TestResolvedCache(t *testing.T) {
	r := newResolved()
	c, d := netip.MustParseAddr("192.168.128.1"), netip.MustParseAddr("1.2.3.4")
	t0 := time.Unix(1000, 0)
	r.put(c, d, "example.com", time.Minute, t0)
	if g := r.get(c, d, t0.Add(30*time.Second)); g != "example.com" {
		t.Fatalf("got %q", g)
	}
	if g := r.get(c, d, t0.Add(2*time.Minute)); g != "" {
		t.Fatalf("vencido debe estar vacío, got %q", g)
	}
	if g := r.get(netip.MustParseAddr("192.168.128.2"), d, t0); g != "" {
		t.Fatalf("otro cliente no debe ver el dominio, got %q", g)
	}
}

func TestStricter(t *testing.T) {
	mk := func(enabled bool, keys ...string) sig {
		s := sig{enabled: enabled, keys: map[string]bool{}}
		for _, k := range keys {
			s.keys[k] = true
		}
		return s
	}
	const allowAll = "c|allow|domain|**||0"
	const blockG = "c|block|domain|*.google.com||0"
	cases := []struct {
		name      string
		prev, cur sig
		want      bool
	}{
		{"igual", mk(true, allowAll), mk(true, allowAll), false},
		{"deshabilitar", mk(true, allowAll), mk(false, allowAll), true},
		{"habilitar no restringe", mk(false), mk(true, allowAll), false},
		{"agregar allow no restringe", mk(true), mk(true, allowAll), false},
		{"agregar block restringe", mk(true, allowAll), mk(true, allowAll, blockG), true},
		{"quitar allow restringe", mk(true, allowAll), mk(true), true},
		{"quitar block no restringe", mk(true, allowAll, blockG), mk(true, allowAll), false},
	}
	for _, c := range cases {
		if got := stricter(c.prev, c.cur); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

type fixedClients struct{ cp dnsd.ClientPolicy }

func (f fixedClients) Lookup(ip netip.Addr) (dnsd.ClientPolicy, bool) {
	if ip.String() == "192.168.128.1" {
		return f.cp, true
	}
	return dnsd.ClientPolicy{}, false
}

type memSink struct{ ev []store.Event }

func (m *memSink) Record(e store.Event) { m.ev = append(m.ev, e) }

func newCollector(t *testing.T, rules ...policy.Rule) (*collector, *memSink, *resolved) {
	t.Helper()
	p, err := policy.New(true, rules, nil)
	if err != nil {
		t.Fatal(err)
	}
	// el sink real exige un store; aquí se usa uno en memoria a través del
	// campo interno, por eso se arma a mano.
	ms := &memSink{}
	cache := newResolved()
	c := &collector{
		clients: fixedClients{dnsd.ClientPolicy{ID: 7, Policy: p}},
		cache:   cache, dedupe: newDedupe(10 * time.Second),
		log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		now: func() time.Time { return time.Unix(2000, 0) },
	}
	c.sink = &sink{ch: make(chan store.Event, 16), done: make(chan struct{})}
	go func() {
		defer close(c.sink.done)
		for e := range c.sink.ch {
			ms.ev = append(ms.ev, e)
		}
	}()
	t.Cleanup(c.sink.Close)
	return c, ms, cache
}

func TestCollectorAttributesDomainAndRule(t *testing.T) {
	c, ms, cache := newCollector(t, policy.Rule{ID: 9, Action: policy.Allow, Kind: policy.KindDomain, Pattern: "example.com"})
	cache.put(netip.MustParseAddr("192.168.128.1"), netip.MustParseAddr("93.184.216.34"), "example.com", time.Hour, time.Unix(2000, 0))

	c.handle(ipv4("192.168.128.1", "93.184.216.34", 6, 443), true)
	c.sink.Close()
	if len(ms.ev) != 1 {
		t.Fatalf("eventos: %+v", ms.ev)
	}
	e := ms.ev[0]
	if !e.Allowed || e.Domain != "example.com" || e.RuleID != 9 || e.Level != policy.LevelClient || e.Port != 443 || e.Proto != "tcp" || e.Source != "conn" || e.ClientID != 7 {
		t.Fatalf("evento: %+v", e)
	}
}

func TestCollectorDenyDefaultAndDedupe(t *testing.T) {
	c, ms, _ := newCollector(t)
	for i := 0; i < 5; i++ { // reintentos del mismo SYN
		c.handle(ipv4("192.168.128.1", "1.1.1.1", 6, 443), false)
	}
	c.handle(ipv4("192.168.128.1", "1.1.1.1", 6, 80), false) // otro puerto: evento distinto
	c.sink.Close()
	if len(ms.ev) != 2 {
		t.Fatalf("dedupe: esperaba 2 eventos, got %d: %+v", len(ms.ev), ms.ev)
	}
	if e := ms.ev[0]; e.Allowed || e.Level != policy.LevelDefault || e.RuleID != 0 {
		t.Fatalf("deny por defecto: %+v", e)
	}
}

func TestCollectorIgnoresUnknownSourceAndIPv6(t *testing.T) {
	c, ms, _ := newCollector(t)
	c.handle(ipv4("10.90.0.50", "1.1.1.1", 6, 443), false)     // no es cliente
	c.handle(append([]byte{0x60}, make([]byte, 39)...), false) // IPv6
	c.sink.Close()
	if len(ms.ev) != 0 {
		t.Fatalf("no debe registrar: %+v", ms.ev)
	}
}

func TestCollectorDisagreementNotAttributed(t *testing.T) {
	// El motor permite example.com pero el firewall lo rechazó (p. ej. una
	// entrada dinámica revocada): se registra el hecho sin atribuir regla.
	c, ms, cache := newCollector(t, policy.Rule{ID: 9, Action: policy.Allow, Kind: policy.KindDomain, Pattern: "example.com"})
	cache.put(netip.MustParseAddr("192.168.128.1"), netip.MustParseAddr("93.184.216.34"), "example.com", time.Hour, time.Unix(2000, 0))
	c.handle(ipv4("192.168.128.1", "93.184.216.34", 6, 443), false)
	c.sink.Close()
	if e := ms.ev[0]; e.Allowed || e.RuleID != 0 || e.Level != policy.LevelDefault {
		t.Fatalf("evento: %+v", e)
	}
}
