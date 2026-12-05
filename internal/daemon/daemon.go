// Package daemon une los componentes de selened: firewall, DNS con política,
// registro de eventos y socket de control.
package daemon

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"selene/internal/ctlsock"
	"selene/internal/dnsd"
	"selene/internal/fw"
	"selene/internal/policy"
	"selene/internal/store"
)

type Config struct {
	DBPath   string
	SockPath string
	Fw       fw.Config
	Gateway  netip.Addr // IP de Macgtw en la red de desarrollo; el DNS escucha solo ahí
	Upstream []string   // resolvedores reales, host:puerto
	// SyncEvery: resincronización periódica de seguridad. Default 30s.
	SyncEvery time.Duration
	// Retention: los eventos más viejos se purgan. Default 30 días.
	Retention time.Duration
}

// Run bloquea hasta que ctx termine.
func Run(ctx context.Context, cfg Config, log *slog.Logger) error {
	// Todo lo que lance Run debe terminar cuando Run retorne, por cualquier causa.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if cfg.SyncEvery == 0 {
		cfg.SyncEvery = 30 * time.Second
	}
	if cfg.Retention == 0 {
		cfg.Retention = 30 * 24 * time.Hour
	}
	if err := ensureForwarding(); err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath)
	if err != nil {
		return err
	}
	defer st.Close()

	nft := fw.NFT{}
	base, err := fw.Base(cfg.Fw)
	if err != nil {
		return err
	}
	if err := nft.Apply(ctx, base); err != nil {
		return fmt.Errorf("aplicando firewall base: %w", err)
	}
	sy := &syncer{st: st, nft: nft, cfg: cfg.Fw, log: log, prev: map[int64]sig{}}
	if err := sy.Sync(ctx); err != nil {
		return fmt.Errorf("sync inicial: %w", err)
	}

	sink := newSink(st, log)
	defer sink.Close()
	cache := newResolved()
	clients := dnsd.StoreClients{Store: st}
	srv := dnsd.New(dnsd.Config{
		Clients:  clients,
		Upstream: dnsd.UDPUpstream{Addrs: cfg.Upstream},
		Opener:   opener{nft: nft, cache: cache},
		Events:   sink,
	})
	col := &collector{clients: clients, sink: sink, cache: cache, dedupe: newDedupe(10 * time.Second), log: log, now: time.Now}
	for group, allowed := range map[uint16]bool{fw.LogGroupDeny: false, fw.LogGroupAllow: true} {
		closeNF, err := col.listen(ctx, group, allowed)
		if err != nil {
			return err
		}
		defer closeNF()
	}
	addr := net.JoinHostPort(cfg.Gateway.String(), "53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return fmt.Errorf("DNS udp %s: %w", addr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		pc.Close()
		return fmt.Errorf("DNS tcp %s: %w", addr, err)
	}
	log.Info("selened en marcha", "dns", addr, "db", cfg.DBPath)

	errc := make(chan error, 2)
	go func() { errc <- srv.Serve(ctx, pc, ln) }()
	go func() { errc <- control(ctx, cfg.SockPath, sy, log) }()

	purge := func() {
		if n, err := st.PurgeEvents(time.Now().Add(-cfg.Retention)); err != nil {
			log.Error("purga de eventos", "err", err)
		} else if n > 0 {
			log.Info("eventos purgados", "n", n)
		}
	}
	purge()
	purgeTick := time.NewTicker(6 * time.Hour)
	defer purgeTick.Stop()
	tick := time.NewTicker(cfg.SyncEvery)
	defer tick.Stop()
	guard := time.NewTicker(5 * time.Second)
	defer guard.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-errc:
			return err
		case <-purgeTick.C:
			purge()
		case <-guard.C:
			// Si alguien recargó el servicio nftables, el firewall completo
			// desaparece y queda el esqueleto de arranque (todo descartado):
			// se vuelve a cargar enseguida en vez de dejar a los clientes sin salida.
			if !nft.HasBase(ctx) {
				log.Warn("el firewall de Selene no está cargado (¿se recargó el servicio nftables?): se vuelve a aplicar")
				if err := nft.Apply(ctx, base); err != nil {
					log.Error("reaplicando el firewall base", "err", err)
					continue
				}
				sy.mu.Lock()
				sy.prev = map[int64]sig{} // lo abierto por el DNS se perdió con la tabla
				sy.mu.Unlock()
				if err := sy.Sync(ctx); err != nil {
					log.Error("sync tras reaplicar el firewall", "err", err)
				}
			}
		case <-tick.C:
			if err := sy.Sync(ctx); err != nil {
				log.Error("sync periódico", "err", err)
			}
		}
	}
}

// ensureForwarding comprueba que el kernel enrute. No lo activa a la fuerza:
// escribir en /proc/sys exige permisos de root, y selened corre sin ellos (solo
// con las capacidades de red). Lo deja activo /etc/sysctl.d/selene.conf desde el
// arranque, y es seguro porque el esqueleto de arranque descarta todo lo
// reenviado hasta que selened carga el firewall completo.
func ensureForwarding() error {
	const f = "/proc/sys/net/ipv4/ip_forward"
	if b, err := os.ReadFile(f); err == nil && strings.TrimSpace(string(b)) == "1" {
		return nil
	}
	if err := os.WriteFile(f, []byte("1"), 0o644); err != nil {
		return fmt.Errorf("net.ipv4.ip_forward no está activo y no puedo activarlo (%v): ejecuta «sysctl -w net.ipv4.ip_forward=1» y déjalo en /etc/sysctl.d/selene.conf", err)
	}
	return nil
}

// control atiende el socket unix: "sync\n" resincroniza el firewall.
func control(ctx context.Context, path string, sy *syncer, log *slog.Logger) error {
	os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return fmt.Errorf("socket de control: %w", err)
	}
	defer os.Remove(path)
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	go func() { <-ctx.Done(); ln.Close() }()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			c.SetDeadline(time.Now().Add(30 * time.Second))
			line, _ := bufio.NewReader(c).ReadString('\n')
			switch strings.TrimSpace(line) {
			case "sync":
				if err := sy.Sync(ctx); err != nil {
					log.Error("sync", "err", err)
					fmt.Fprintf(c, "error: %v\n", err)
					return
				}
				fmt.Fprintln(c, "ok")
			default:
				fmt.Fprintln(c, "error: comando desconocido")
			}
		}()
	}
}

// Poke pide a un selened en marcha que resincronice (ver ctlsock).
func Poke(path string) error { return ctlsock.Poke(path) }

// ---- sincronización del firewall ----

type sig struct {
	ip      netip.Addr
	enabled bool
	keys    map[string]bool // "nivel|acción|tipo|patrón|proto|puerto"
}

type syncer struct {
	mu   sync.Mutex
	st   *store.Store
	nft  fw.NFT
	cfg  fw.Config
	log  *slog.Logger
	prev map[int64]sig
}

func ruleKeys(lvl string, rs []policy.Rule, into map[string]bool) {
	for _, r := range rs {
		into[fmt.Sprintf("%s|%s|%s|%s|%s|%d", lvl, r.Action, r.Kind, r.Pattern, r.Proto, r.Port)] = true
	}
}

// stricter dice si la política nueva puede cortar algo que la anterior
// permitía: cliente que deja de estar habilitado, regla block nueva o allow
// quitada.
func stricter(prev, cur sig) bool {
	if prev.enabled && !cur.enabled {
		return true
	}
	for k := range cur.keys {
		if !prev.keys[k] && strings.Contains(k, "|block|") {
			return true
		}
	}
	for k := range prev.keys {
		if !cur.keys[k] && strings.Contains(k, "|allow|") {
			return true
		}
	}
	return false
}

func (s *syncer) Sync(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rows, err := s.st.Snapshot()
	if err != nil {
		return err
	}
	pub, err := s.st.ListPublished()
	if err != nil {
		return err
	}

	// Si varios clientes comparten IP (leases viejos), solo el visto más
	// recientemente es el titular; los demás no cuentan como habilitados.
	holder := map[string]store.ClientRow{}
	for _, r := range rows {
		if h, ok := holder[r.IP]; !ok || r.LastSeen > h.LastSeen {
			holder[r.IP] = r
		}
	}

	var state fw.State
	cur := map[int64]sig{}
	for _, r := range rows {
		ip, err := netip.ParseAddr(r.IP)
		if err != nil || !ip.Is4() {
			continue
		}
		enabled := r.State == store.StateEnabled && holder[r.IP].ID == r.ID
		sg := sig{ip: ip, enabled: enabled, keys: map[string]bool{}}
		ruleKeys("c", r.Client, sg.keys)
		ruleKeys("t", r.Template, sg.keys)
		cur[r.ID] = sg
		state.Clients = append(state.Clients, fw.Client{
			MAC: r.MAC, IP: ip, Enabled: enabled, Client: r.Client, Template: r.Template,
		})
	}
	for _, p := range pub {
		ip, err := netip.ParseAddr(p.ClientIP)
		if err != nil {
			continue
		}
		state.Published = append(state.Published, fw.Published{
			Proto: p.Proto, HostPort: p.HostPort, ClientIP: ip, ClientPort: p.ClientPort, Enabled: p.Enabled,
		})
	}

	script, err := fw.Sync(s.cfg, state)
	if err != nil {
		return err
	}
	if err := s.nft.Apply(ctx, script); err != nil {
		return err
	}

	// Recién con las reglas nuevas vigentes se corta lo que ya no corresponde.
	for id, c := range cur {
		p, seen := s.prev[id]
		if !seen || !stricter(p, c) {
			continue
		}
		s.log.Info("política más estricta: revocando", "client", id, "ip", p.ip)
		if err := s.nft.RevokeClient(ctx, p.ip); err != nil {
			s.log.Error("revocar dinámicos", "err", err)
		}
		if err := s.nft.DropConntrack(ctx, p.ip); err != nil {
			s.log.Error("conntrack", "err", err)
		}
	}
	s.prev = cur
	return nil
}

// ---- registro de eventos asíncrono ----

type sink struct {
	mu     sync.RWMutex
	closed bool
	ch     chan store.Event
	done   chan struct{}
	log    *slog.Logger
}

func newSink(st *store.Store, log *slog.Logger) *sink {
	s := &sink{ch: make(chan store.Event, 1024), done: make(chan struct{}), log: log}
	go func() {
		defer close(s.done)
		for e := range s.ch {
			if err := st.AddEvent(e); err != nil {
				log.Error("guardando evento", "err", err)
			}
		}
	}()
	return s
}

func (s *sink) Record(e store.Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed {
		return
	}
	select {
	case s.ch <- e:
	default:
		s.log.Warn("cola de eventos llena, se descarta un evento")
	}
}

func (s *sink) Close() {
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
	s.mu.Unlock()
	<-s.done
}
