package dnsd

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"selene/internal/policy"
	"selene/internal/store"
)

type fakeClients struct {
	cp ClientPolicy
	ok bool
}

func (f fakeClients) Lookup(netip.Addr) (ClientPolicy, bool) { return f.cp, f.ok }

type fakeUpstream struct {
	answers map[string][]dns.RR // por nombre (con punto final) y tipo A/AAAA/CNAME mezclados
	err     error
}

func (f fakeUpstream) Exchange(_ context.Context, m *dns.Msg) (*dns.Msg, error) {
	if f.err != nil {
		return nil, f.err
	}
	r := new(dns.Msg)
	r.SetReply(m)
	r.Answer = f.answers[m.Question[0].Name]
	return r, nil
}

type fakeOpener struct {
	mu  sync.Mutex
	got map[netip.Addr]time.Duration
	err error
}

func (o *fakeOpener) Allow(_ context.Context, _ netip.Addr, dst netip.Addr, ttl time.Duration, _ string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.got == nil {
		o.got = map[netip.Addr]time.Duration{}
	}
	o.got[dst] = ttl
	return o.err
}

type sink struct {
	mu sync.Mutex
	ev []store.Event
}

func (s *sink) all() []store.Event {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]store.Event(nil), s.ev...)
}

func (o *fakeOpener) snap() map[netip.Addr]time.Duration {
	o.mu.Lock()
	defer o.mu.Unlock()
	m := map[netip.Addr]time.Duration{}
	for k, v := range o.got {
		m[k] = v
	}
	return m
}

func (s *sink) Record(e store.Event) { s.mu.Lock(); s.ev = append(s.ev, e); s.mu.Unlock() }

func a(name, ip string, ttl uint32) dns.RR {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.ParseIP(ip)}
}
func cname(name, target string) dns.RR {
	return &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target}
}

type env struct {
	srv    *Server
	op     *fakeOpener
	events *sink
	addr   string
}

func setup(t *testing.T, cp fakeClients, up fakeUpstream) *env {
	t.Helper()
	return setupOp(t, cp, up, nil)
}

func setupOp(t *testing.T, cp fakeClients, up fakeUpstream, opErr error) *env {
	t.Helper()
	e := &env{op: &fakeOpener{err: opErr}, events: &sink{}}
	e.srv = New(Config{Clients: cp, Upstream: up, Opener: e.op, Events: e.events})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.srv.Serve(ctx, pc, ln); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	e.addr = pc.LocalAddr().String()
	time.Sleep(20 * time.Millisecond)
	return e
}

func (e *env) ask(t *testing.T, name string, qt uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qt)
	r, _, err := (&dns.Client{Timeout: 3 * time.Second}).Exchange(m, e.addr)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func pol(t *testing.T, enabled bool, client ...policy.Rule) fakeClients {
	t.Helper()
	p, err := policy.New(enabled, client, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fakeClients{cp: ClientPolicy{ID: 5, Policy: p}, ok: true}
}

func allowDom(p string) policy.Rule {
	return policy.Rule{ID: 11, Action: policy.Allow, Kind: policy.KindDomain, Pattern: p}
}

func TestUnknownClientRefused(t *testing.T) {
	e := setup(t, fakeClients{}, fakeUpstream{})
	if r := e.ask(t, "a.com", dns.TypeA); r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode %d", r.Rcode)
	}
}

func TestPendingClientBlockedButLogged(t *testing.T) {
	e := setup(t, pol(t, false, allowDom("**")), fakeUpstream{})
	if r := e.ask(t, "www.google.com", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %d", r.Rcode)
	}
	ev := e.events.all()
	if len(ev) != 1 || ev[0].Allowed || ev[0].Level != policy.LevelDisabled || ev[0].Domain != "www.google.com" || ev[0].ClientID != 5 {
		t.Fatalf("eventos: %+v", ev)
	}
}

func TestDefaultDenyNXDOMAIN(t *testing.T) {
	e := setup(t, pol(t, true), fakeUpstream{})
	if r := e.ask(t, "x.com", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %d", r.Rcode)
	}
	if len(e.op.snap()) != 0 || e.events.all()[0].Level != policy.LevelDefault {
		t.Fatal("no debe abrir nada y debe registrar default")
	}
}

func TestAllowedOpensFirewallAndLogs(t *testing.T) {
	up := fakeUpstream{answers: map[string][]dns.RR{
		"www.example.com.": {cname("www.example.com.", "cdn.example.net."), a("cdn.example.net.", "93.184.216.34", 300)},
	}}
	e := setup(t, pol(t, true, allowDom("www.example.com")), up)
	r := e.ask(t, "www.example.com", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 2 {
		t.Fatalf("resp: %v", r)
	}
	ttl, ok := e.op.snap()[netip.MustParseAddr("93.184.216.34")]
	if !ok || ttl != 300*time.Second+60*time.Second {
		t.Fatalf("apertura: %v", e.op.snap())
	}
	ev := e.events.all()[0]
	if !ev.Allowed || ev.RuleID != 11 || ev.DstIP != "93.184.216.34" || ev.Level != policy.LevelClient {
		t.Fatalf("evento: %+v", ev)
	}
}

func TestPrivateAnswerDroppedUnderWildcard(t *testing.T) {
	up := fakeUpstream{answers: map[string][]dns.RR{
		"evil.com.": {a("evil.com.", "10.0.2.2", 60)},
		"mix.com.":  {a("mix.com.", "192.168.1.5", 60), a("mix.com.", "1.2.3.4", 60)},
	}}
	e := setup(t, pol(t, true, allowDom("**")), up)
	if r := e.ask(t, "evil.com", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("solo privada debe dar NXDOMAIN, rcode %d", r.Rcode)
	}
	r := e.ask(t, "mix.com", dns.TypeA)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "1.2.3.4" {
		t.Fatalf("debe quedar solo la pública: %v", r.Answer)
	}
	if _, bad := e.op.snap()[netip.MustParseAddr("10.0.2.2")]; bad || len(e.op.snap()) != 1 {
		t.Fatalf("no debe abrir IPs privadas: %v", e.op.snap())
	}
}

func TestExactDomainRuleDoesNotOpenPrivate(t *testing.T) {
	up := fakeUpstream{answers: map[string][]dns.RR{"intra.corp.": {a("intra.corp.", "192.168.1.5", 60)}}}
	e := setup(t, pol(t, true, allowDom("intra.corp")), up)
	if r := e.ask(t, "intra.corp", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Fatalf("rcode %d", r.Rcode)
	}
	// con regla explícita de CIDR sí pasa
	e2 := setup(t, pol(t, true, allowDom("intra.corp"),
		policy.Rule{Action: policy.Allow, Kind: policy.KindCIDR, Pattern: "192.168.1.0/24"}), up)
	if r := e2.ask(t, "intra.corp", dns.TypeA); r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("con CIDR explícito debe pasar: %v", r)
	}
}

func TestIPBlockRuleDropsThatAddress(t *testing.T) {
	up := fakeUpstream{answers: map[string][]dns.RR{"x.com.": {a("x.com.", "1.1.1.1", 60), a("x.com.", "2.2.2.2", 60)}}}
	e := setup(t, pol(t, true, allowDom("x.com"),
		policy.Rule{Action: policy.Block, Kind: policy.KindIP, Pattern: "1.1.1.1"}), up)
	r := e.ask(t, "x.com", dns.TypeA)
	if len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "2.2.2.2" {
		t.Fatalf("got %v", r.Answer)
	}
}

func TestHTTPSQueryEmptyAndNotLogged(t *testing.T) {
	e := setup(t, pol(t, true, allowDom("x.com")), fakeUpstream{})
	r := e.ask(t, "x.com", dns.TypeHTTPS)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("got %v", r)
	}
	if len(e.events.all()) != 0 || len(e.op.snap()) != 0 {
		t.Fatal("HTTPS no debe registrar ni abrir")
	}
}

func TestUpstreamFailureAndOpenerFailure(t *testing.T) {
	e := setup(t, pol(t, true, allowDom("x.com")), fakeUpstream{err: context.DeadlineExceeded})
	if r := e.ask(t, "x.com", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("rcode %d", r.Rcode)
	}
	up := fakeUpstream{answers: map[string][]dns.RR{"x.com.": {a("x.com.", "1.1.1.1", 60)}}}
	e = setupOp(t, pol(t, true, allowDom("x.com")), up, context.Canceled)
	if r := e.ask(t, "x.com", dns.TypeA); r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("firewall caído debe dar SERVFAIL, rcode %d", r.Rcode)
	}
}

func aaaa(name, ip string) dns.RR {
	return &dns.AAAA{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP(ip)}
}

func TestIPv6AnswersDroppedAsNODATA(t *testing.T) {
	up := fakeUpstream{answers: map[string][]dns.RR{
		"x.com.": {aaaa("x.com.", "2606:4700::6814:179a")},
	}}
	e := setup(t, pol(t, true, allowDom("x.com")), up)
	r := e.ask(t, "x.com", dns.TypeAAAA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 {
		t.Fatalf("AAAA debe dar NOERROR sin respuestas, got rcode=%d %v", r.Rcode, r.Answer)
	}
	if len(e.op.snap()) != 0 {
		t.Fatal("no debe intentar abrir IPv6")
	}
	if ev := e.events.all(); len(ev) != 1 || !ev[0].Allowed {
		t.Fatalf("la consulta permitida debe registrarse: %+v", ev)
	}
}

func TestANYRefused(t *testing.T) {
	e := setup(t, pol(t, true, allowDom("**")), fakeUpstream{})
	if r := e.ask(t, "x.com", dns.TypeANY); r.Rcode != dns.RcodeRefused {
		t.Fatalf("rcode %d", r.Rcode)
	}
}
