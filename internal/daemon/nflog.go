package daemon

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/florianl/go-nflog/v2"

	"selene/internal/dnsd"
	"selene/internal/fw"
	"selene/internal/policy"
	"selene/internal/store"
)

// ---- correlación IP -> dominio ----

// resolved recuerda qué dominio abrió cada (cliente, destino), para mostrar el
// dominio en las conexiones y poder crear reglas de dominio desde ellas.
type resolved struct {
	mu sync.Mutex
	m  map[[2]netip.Addr]resEntry
}

type resEntry struct {
	domain string
	until  time.Time
}

func newResolved() *resolved { return &resolved{m: map[[2]netip.Addr]resEntry{}} }

func (r *resolved) put(client, dst netip.Addr, domain string, ttl time.Duration, now time.Time) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.m) > 8192 { // poda perezosa
		for k, v := range r.m {
			if now.After(v.until) {
				delete(r.m, k)
			}
		}
	}
	r.m[[2]netip.Addr{client, dst}] = resEntry{domain, now.Add(ttl)}
}

func (r *resolved) get(client, dst netip.Addr, now time.Time) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if e, ok := r.m[[2]netip.Addr{client, dst}]; ok && now.Before(e.until) {
		return e.domain
	}
	return ""
}

// opener abre el firewall y recuerda el dominio de cada apertura.
type opener struct {
	nft   fw.NFT
	cache *resolved
}

func (o opener) Allow(ctx context.Context, client, dst netip.Addr, ttl time.Duration, domain string) error {
	if err := o.nft.Allow(ctx, client, dst, ttl); err != nil {
		return err
	}
	o.cache.put(client, dst, domain, ttl, time.Now())
	return nil
}

// ---- paquetes ----

type packet struct {
	src, dst netip.Addr
	proto    string // tcp | udp | icmp | ip<N>
	port     uint16 // puerto destino, 0 si no aplica
}

// parsePacket interpreta una cabecera IPv4 (lo que entrega NFLOG en la
// familia inet). IPv6 y paquetes truncados devuelven ok=false.
func parsePacket(b []byte) (p packet, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 {
		return p, false
	}
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(b) < ihl {
		return p, false
	}
	p.src = netip.AddrFrom4([4]byte(b[12:16]))
	p.dst = netip.AddrFrom4([4]byte(b[16:20]))
	switch b[9] {
	case 6, 17:
		p.proto = map[byte]string{6: "tcp", 17: "udp"}[b[9]]
		if len(b) >= ihl+4 {
			p.port = binary.BigEndian.Uint16(b[ihl+2 : ihl+4])
		}
	case 1:
		p.proto = "icmp"
	default:
		p.proto = fmt.Sprintf("ip%d", b[9])
	}
	return p, true
}

// ---- deduplicación ----

// dedupe evita que un cliente que reintenta (SYN, handshakes) inunde el registro.
type dedupe struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[string]time.Time
}

func newDedupe(w time.Duration) *dedupe { return &dedupe{window: w, seen: map[string]time.Time{}} }

// first devuelve true si la clave no se vio dentro de la ventana.
func (d *dedupe) first(key string, now time.Time) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.seen) > 4096 {
		for k, t := range d.seen {
			if now.Sub(t) > d.window {
				delete(d.seen, k)
			}
		}
	}
	if t, ok := d.seen[key]; ok && now.Sub(t) < d.window {
		return false
	}
	d.seen[key] = now
	return true
}

// ---- colector ----

type collector struct {
	clients dnsd.Clients
	sink    *sink
	cache   *resolved
	dedupe  *dedupe
	log     *slog.Logger
	now     func() time.Time
}

// handle convierte un paquete registrado por nftables en un evento. allowed
// distingue el grupo de aceptados (conexiones nuevas) del de rechazados.
func (c *collector) handle(payload []byte, allowed bool) {
	p, ok := parsePacket(payload)
	if !ok {
		return
	}
	cp, ok := c.clients.Lookup(p.src)
	if !ok {
		return // origen que no es un cliente registrado (ruido de la LAN)
	}
	now := c.now()
	key := fmt.Sprintf("%d|%s|%s|%d|%t", cp.ID, p.dst, p.proto, p.port, allowed)
	if !c.dedupe.first(key, now) {
		return
	}
	domain := c.cache.get(p.src, p.dst, now)
	d := cp.Policy.Decide(policy.Query{Domain: domain, IP: p.dst, Proto: p.proto, Port: p.port})
	e := store.Event{
		TS: now, ClientID: cp.ID, SrcIP: p.src.String(), Source: "conn",
		Domain: domain, DstIP: p.dst.String(), Proto: p.proto, Port: p.port,
		Allowed: allowed, Level: d.Level,
	}
	if d.Rule != nil && d.Allowed == allowed {
		e.RuleID = d.Rule.ID
	}
	if d.Allowed != allowed {
		// El motor y el firewall discrepan (por ejemplo, una entrada dinámica
		// abierta bajo una política anterior): no se atribuye a una regla.
		e.Level, e.RuleID = policy.LevelDefault, 0
	}
	c.sink.Record(e)
}

// listen se suscribe a un grupo NFLOG hasta que ctx termine.
func (c *collector) listen(ctx context.Context, group uint16, allowed bool) (func() error, error) {
	nf, err := nflog.Open(&nflog.Config{
		Group: group, Copymode: nflog.CopyPacket, Bufsize: 128,
	})
	if err != nil {
		return nil, fmt.Errorf("nflog grupo %d: %w", group, err)
	}
	hook := func(a nflog.Attribute) int {
		if a.Payload != nil {
			c.handle(*a.Payload, allowed)
		}
		return 0
	}
	errfn := func(err error) int {
		// Socket cerrado o contexto terminado: dejar de leer. Si se devolviera 0
		// el lector reintentaría sin fin sobre un descriptor inválido.
		if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) || errors.Is(err, syscall.EBADF) {
			return 1
		}
		// Otros errores (p. ej. ENOBUFS si el kernel descartó paquetes por
		// carga) son transitorios: se registran y se sigue.
		c.log.Error("nflog", "group", group, "err", err)
		return 0
	}
	if err := nf.RegisterWithErrorFunc(ctx, hook, errfn); err != nil {
		nf.Close()
		return nil, fmt.Errorf("nflog grupo %d: %w", group, err)
	}
	return nf.Close, nil
}
