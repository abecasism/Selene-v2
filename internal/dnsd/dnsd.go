// Package dnsd es el resolvedor DNS con política de Selene. Es el "proxy de
// dominios": decide por cliente qué nombres se resuelven, registra cada
// consulta y abre en el firewall solo las IPs de los nombres permitidos.
package dnsd

import (
	"context"
	"net"
	"net/netip"
	"time"

	"github.com/miekg/dns"

	"selene/internal/policy"
	"selene/internal/store"
)

// ClientPolicy es lo que el servidor necesita saber de quien consulta.
type ClientPolicy struct {
	ID     int64
	Policy *policy.Policy
}

// Clients identifica al cliente por la IP de origen. ok=false si no está
// registrado (se responde REFUSED).
type Clients interface {
	Lookup(ip netip.Addr) (ClientPolicy, bool)
}

// Upstream reenvía una consulta a un resolvedor real.
type Upstream interface {
	Exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error)
}

// Opener abre en el firewall el paso cliente -> destino durante ttl.
// domain es el nombre consultado que originó la apertura (para correlacionar
// después las conexiones con su dominio). Debe completarse antes de devolver
// la respuesta al cliente.
type Opener interface {
	Allow(ctx context.Context, client, dst netip.Addr, ttl time.Duration, domain string) error
}

// EventSink recibe el registro de actividad.
type EventSink interface {
	Record(store.Event)
}

type Config struct {
	Clients  Clients
	Upstream Upstream
	Opener   Opener
	Events   EventSink
	// Grace se suma al TTL del registro para el timeout en el firewall, de
	// modo que una caché del cliente no sobreviva a la apertura. Default 60s.
	Grace time.Duration
	// Timeout de la consulta upstream. Default 5s.
	Timeout time.Duration
	Now     func() time.Time
}

type Server struct{ cfg Config }

func New(cfg Config) *Server {
	if cfg.Grace == 0 {
		cfg.Grace = 60 * time.Second
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 5 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Server{cfg: cfg}
}

// Serve atiende UDP y TCP sobre los listeners dados hasta que ctx termine.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn, ln net.Listener) error {
	udp := &dns.Server{PacketConn: pc, Handler: s}
	tcp := &dns.Server{Listener: ln, Handler: s}
	errc := make(chan error, 2)
	go func() { errc <- udp.ActivateAndServe() }()
	go func() { errc <- tcp.ActivateAndServe() }()
	select {
	case <-ctx.Done():
		udp.Shutdown()
		tcp.Shutdown()
		return nil
	case err := <-errc:
		udp.Shutdown()
		tcp.Shutdown()
		return err
	}
}

func (s *Server) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	_ = w.WriteMsg(s.handle(w.RemoteAddr(), r))
}

func reply(r *dns.Msg, rcode int) *dns.Msg {
	m := new(dns.Msg)
	m.SetRcode(r, rcode)
	m.RecursionAvailable = true
	return m
}

func (s *Server) handle(remote net.Addr, r *dns.Msg) *dns.Msg {
	if r.Opcode != dns.OpcodeQuery {
		return reply(r, dns.RcodeNotImplemented)
	}
	if len(r.Question) != 1 {
		return reply(r, dns.RcodeFormatError)
	}
	q := r.Question[0]
	ap, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return reply(r, dns.RcodeRefused)
	}
	src := ap.Addr().Unmap()
	cp, ok := s.cfg.Clients.Lookup(src)
	if !ok {
		return reply(r, dns.RcodeRefused)
	}
	if q.Qtype == dns.TypeANY {
		return reply(r, dns.RcodeRefused)
	}
	name := policy.NormalizeDomain(q.Name)
	// HTTPS/SVCB llevan pistas ECH que impedirían ver el SNI: se responde
	// vacío para que el cliente use A/AAAA. No se registran (ruido).
	quiet := q.Qtype == dns.TypeHTTPS || q.Qtype == dns.TypeSVCB

	d := cp.Policy.Decide(policy.Query{Domain: name})
	if !d.Allowed {
		if !quiet {
			s.record(cp.ID, src, name, netip.Addr{}, d)
		}
		return reply(r, dns.RcodeNameError)
	}
	if quiet {
		return reply(r, dns.RcodeSuccess)
	}

	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.Timeout)
	defer cancel()
	fwd := r.Copy()
	fwd.Id = dns.Id()
	up, err := s.cfg.Upstream.Exchange(ctx, fwd)
	if err != nil || up == nil {
		s.record(cp.ID, src, name, netip.Addr{}, d)
		return reply(r, dns.RcodeServerFailure)
	}

	// Filtrar direcciones: solo pasan las que la política admite para este
	// dominio. Las no públicas exigen una regla explícita de IP/CIDR.
	var kept []dns.RR
	var first netip.Addr
	dropped := policy.Decision{}
	hadAddr := false
	opened := map[netip.Addr]bool{}
	for _, rr := range up.Answer {
		a, ttl, isAddr := rrAddr(rr)
		if !isAddr {
			kept = append(kept, rr)
			continue
		}
		if !a.Is4() {
			// Macgtw es solo IPv4: no hay forma de abrir un destino IPv6, así
			// que el AAAA se descarta y el cliente cae a IPv4 (NODATA).
			continue
		}
		hadAddr = true
		qy := policy.Query{Domain: name, IP: a}
		if !policy.IsPublic(a) {
			qy.Domain = ""
		}
		dd := cp.Policy.Decide(qy)
		if !dd.Allowed {
			dropped = dd
			continue
		}
		if !opened[a] {
			if err := s.cfg.Opener.Allow(ctx, src, a, time.Duration(ttl)*time.Second+s.cfg.Grace, name); err != nil {
				// Sin poder abrir el firewall no se promete conectividad.
				return reply(r, dns.RcodeServerFailure)
			}
			opened[a] = true
		}
		if !first.IsValid() {
			first = a
		}
		kept = append(kept, rr)
	}
	if hadAddr && !first.IsValid() {
		s.record(cp.ID, src, name, netip.Addr{}, dropped)
		return reply(r, dns.RcodeNameError)
	}

	resp := up.Copy()
	resp.Id = r.Id
	resp.Answer = kept
	resp.Extra = onlyOPT(resp.Extra) // sin glue con IPs sin filtrar
	resp.RecursionAvailable = true
	resp.Authoritative = false
	s.record(cp.ID, src, name, first, d)
	return resp
}

func rrAddr(rr dns.RR) (a netip.Addr, ttl uint32, ok bool) {
	switch v := rr.(type) {
	case *dns.A:
		a, ok = netip.AddrFromSlice(v.A)
	case *dns.AAAA:
		a, ok = netip.AddrFromSlice(v.AAAA)
	}
	return a.Unmap(), rr.Header().Ttl, ok
}

func onlyOPT(rrs []dns.RR) []dns.RR {
	var out []dns.RR
	for _, rr := range rrs {
		if rr.Header().Rrtype == dns.TypeOPT {
			out = append(out, rr)
		}
	}
	return out
}

func (s *Server) record(clientID int64, src netip.Addr, domain string, dst netip.Addr, d policy.Decision) {
	if s.cfg.Events == nil {
		return
	}
	e := store.Event{
		TS: s.cfg.Now(), ClientID: clientID, SrcIP: src.String(), Source: "dns",
		Domain: domain, Allowed: d.Allowed, Level: d.Level,
	}
	if dst.IsValid() {
		e.DstIP = dst.String()
	}
	if d.Rule != nil {
		e.RuleID = d.Rule.ID
	}
	s.cfg.Events.Record(e)
}
