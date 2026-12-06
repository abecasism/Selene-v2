package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"selene/internal/sshx"
)

// Sesiones de terminal reenganchables. El shell vive en el servidor, no en el
// websocket: si la página se desconecta (el navegador duerme la pestaña, se
// cambia de página, se corta la red) la sesión sigue viva el plazo de
// ssh.terminal_detached_minutes, guardando la salida reciente, y al volver la
// página se reengancha. Cada pestaña tiene su propio identificador (en
// sessionStorage), así que una pestaña nueva abre una sesión distinta.

const (
	termBufMax       = 256 << 10 // salida reciente que se reenvía al reenganchar
	termMaxPerClient = 8         // terminales (casillas 1 a 8) por cliente
)

var termSessionID = regexp.MustCompile(`^[0-9a-f]{16,64}$`)

type termRegistry struct {
	mu sync.Mutex
	m  map[string]*termSess
}

func termKey(client int64, sid string) string { return fmt.Sprintf("%d:%s", client, sid) }

func (r *termRegistry) closeAll() {
	r.mu.Lock()
	all := make([]*termSess, 0, len(r.m))
	for _, t := range r.m {
		all = append(all, t)
	}
	r.mu.Unlock()
	for _, t := range all {
		t.end("shutdown", "")
	}
}

// sessionsOf devuelve las sesiones persistentes de un cliente, por número.
// Hay que tener r.mu tomado.
func (r *termRegistry) sessionsOf(client int64) []*termSess {
	var out []*termSess
	for _, t := range r.m {
		if t.clientID == client {
			out = append(out, t)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].slot < out[j].slot })
	return out
}

func (r *termRegistry) bySlot(client int64, slot int) *termSess {
	for _, t := range r.sessionsOf(client) {
		if t.slot == slot {
			return t
		}
	}
	return nil
}

// freeSlot devuelve el menor número de terminal libre, o 0 si están todos ocupados.
func (r *termRegistry) freeSlot(client int64) int {
	used := map[int]bool{}
	for _, t := range r.sessionsOf(client) {
		used[t.slot] = true
	}
	for n := 1; n <= termMaxPerClient; n++ {
		if !used[n] {
			return n
		}
	}
	return 0
}

// termInfo describe una sesión para la lista de la página.
type termInfo struct {
	Slot      int   `json:"slot"`
	Attached  bool  `json:"attached"`
	Started   int64 `json:"started"`              // epoch ms
	Last      int64 `json:"last"`                 // última actividad, epoch ms
	ExpiresIn int   `json:"expires_in,omitempty"` // segundos que le quedan sin página (solo si no hay página)
}

func (s *Server) termList(client int64) []termInfo {
	s.terms.mu.Lock()
	defer s.terms.mu.Unlock()
	out := []termInfo{}
	for _, t := range s.terms.sessionsOf(client) {
		t.mu.Lock()
		in := termInfo{Slot: t.slot, Attached: t.att != nil, Started: t.started.UnixMilli(), Last: time.Unix(0, t.last.Load()).UnixMilli()}
		if t.att == nil {
			in.ExpiresIn = max(0, int((s.termDetach - time.Since(t.detachedAt)).Seconds()))
		}
		t.mu.Unlock()
		out = append(out, in)
	}
	return out
}

// termAttach es una página conectada a una sesión.
type termAttach struct {
	ws     *websocket.Conn
	ctx    context.Context
	gone   chan struct{}
	once   sync.Once
	reason string
}

func (a *termAttach) finish(reason string) {
	a.once.Do(func() { a.reason = reason; close(a.gone) })
}

// why es el motivo de cierre; solo se lee después de gone.
func (a *termAttach) why() string { return a.reason }

func (a *termAttach) ctrl(m ctrlMsg) {
	b, _ := json.Marshal(m)
	ctx, c := context.WithTimeout(a.ctx, 5*time.Second)
	defer c()
	_ = a.ws.Write(ctx, websocket.MessageText, b)
}

type termSess struct {
	srv        *Server
	key        string
	sid        string
	slot       int // número de terminal del cliente (1 a termMaxPerClient); 0 = efímera
	started    time.Time
	clientID   int64
	user       string
	sess       *ssh.Session
	stdin      io.WriteCloser
	release    func()
	persistent bool
	unlimited  atomic.Bool
	last       atomic.Int64

	mu         sync.Mutex
	buf        []byte
	att        *termAttach
	detachedAt time.Time
	ended      bool
	done       chan struct{}
	endOnce    sync.Once
}

func (t *termSess) touch() { t.last.Store(time.Now().UnixNano()) }

// Write recibe la salida del shell: la guarda y, si hay página, se la manda.
// Nunca devuelve error: que la página se caiga no debe matar al shell.
func (t *termSess) Write(p []byte) (int, error) {
	t.touch()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.buf = append(t.buf, p...)
	if len(t.buf) > 2*termBufMax {
		t.buf = append(t.buf[:0], t.buf[len(t.buf)-termBufMax:]...)
	}
	if a := t.att; a != nil {
		ctx, c := context.WithTimeout(a.ctx, 10*time.Second)
		err := a.ws.Write(ctx, websocket.MessageBinary, p)
		c()
		if err != nil {
			t.detachLocked(a, "ping")
		}
	}
	return len(p), nil
}

// attach conecta una página: primero avisa si es una sesión retomada, luego le
// reenvía la salida guardada y desde ahí le llega la salida en vivo, en orden.
// Si había otra página conectada, la desplaza.
func (t *termSess) attach(a *termAttach, resumed bool) {
	t.mu.Lock()
	old := t.att
	t.att = a
	t.touch()
	unlimited := t.unlimited.Load()
	a.ctrl(ctrlMsg{Type: "attached", Resumed: &resumed, Slot: t.slot, Sid: t.sid, Unlimited: &unlimited})
	if n := len(t.buf); n > 0 {
		ctx, c := context.WithTimeout(a.ctx, 10*time.Second)
		_ = a.ws.Write(ctx, websocket.MessageBinary, t.buf[max(0, n-termBufMax):])
		c()
	}
	t.mu.Unlock()
	if old != nil {
		old.ctrl(ctrlMsg{Type: "error", Msg: "Esta sesión se abrió en otra pestaña."})
		old.finish("taken")
	}
}

func (t *termSess) detach(a *termAttach, reason string) {
	t.mu.Lock()
	t.detachLocked(a, reason)
	t.mu.Unlock()
}

func (t *termSess) detachLocked(a *termAttach, reason string) {
	a.finish(reason)
	if t.att != a {
		return // ya lo desplazó otra página
	}
	t.att = nil
	t.detachedAt = time.Now()
	t.srv.log.Info("terminal desconectado", "client", t.clientID, "motivo", reason, "sesion_persistente", t.persistent)
	if !t.persistent {
		go t.end(reason, "")
	}
}

// end termina la sesión del todo y le dice por qué a la página, si la hay.
func (t *termSess) end(reason, msg string) {
	t.endOnce.Do(func() {
		t.mu.Lock()
		t.ended = true
		a := t.att
		t.att = nil
		t.mu.Unlock()
		if a != nil {
			if msg != "" {
				a.ctrl(ctrlMsg{Type: "error", Msg: msg})
			}
			if reason == "exit" {
				a.ctrl(ctrlMsg{Type: "exit"})
			}
			a.finish(reason)
		}
		close(t.done)
		t.sess.Close()
		t.release()
		t.srv.terms.mu.Lock()
		if t.srv.terms.m[t.key] == t {
			delete(t.srv.terms.m, t.key)
		}
		t.srv.terms.mu.Unlock()
		t.srv.log.Info("terminal cerrado", "client", t.clientID, "user", t.user, "motivo", reason)
	})
}

// watch aplica el límite de inactividad (solo con página conectada) y el plazo
// de gracia (solo sin ella).
func (t *termSess) watch() {
	s := t.srv
	limit := s.idleLimit()
	quick := limit
	if t.persistent {
		quick = min(quick, s.termDetach)
	}
	tick := min(30*time.Second, max(quick/4, 20*time.Millisecond))
	tk := time.NewTicker(tick)
	defer tk.Stop()
	for {
		select {
		case <-t.done:
			return
		case <-tk.C:
			t.mu.Lock()
			attached, since := t.att != nil, t.detachedAt
			t.mu.Unlock()
			switch {
			case attached && !t.unlimited.Load() && time.Since(time.Unix(0, t.last.Load())) > limit:
				s.log.Info("terminal cerrado por inactividad", "client", t.clientID, "user", t.user)
				t.end("idle", "Sesión cerrada por inactividad ("+limit.Round(time.Second).String()+" sin teclas ni salida). Puedes activar «Sin límite» antes de la próxima.")
			case t.persistent && !attached && time.Since(since) > s.termDetach:
				t.end("expired", "")
			}
		}
	}
}

// openTermSession devuelve la sesión que pide la página: la existente si
// reconoce el identificador, o una nueva.
func (s *Server) openTermSession(conn *sshx.Conn, clientID int64, start ctrlMsg, rows, cols int) (*termSess, bool, error) {
	sid := start.Session
	persistent := s.termDetach > 0 && termSessionID.MatchString(sid)
	key := ""
	slot := 0
	s.terms.mu.Lock()
	defer s.terms.mu.Unlock()
	resume := func(t *termSess) (*termSess, bool, error) {
		t.mu.Lock()
		ended := t.ended
		t.mu.Unlock()
		if ended {
			return nil, false, nil
		}
		// El estado de «Sin límite» es de la sesión: al reengancharse manda el
		// del servidor (la página lo muestra), no el que traiga la casilla.
		return t, true, nil
	}
	// Retomar desde la lista de sesiones: se pide el terminal por su número.
	if start.Take > 0 {
		if t := s.terms.bySlot(clientID, start.Take); t != nil {
			if t, ok, _ := resume(t); ok {
				return t, true, nil
			}
		}
		return nil, false, fmt.Errorf("El terminal %d ya no existe (terminó o venció).", start.Take)
	}
	if persistent {
		key = termKey(clientID, sid)
		if t, ok := s.terms.m[key]; ok {
			if t, ok, _ := resume(t); ok {
				return t, true, nil
			}
		}
		if slot = s.terms.freeSlot(clientID); slot == 0 {
			return nil, false, fmt.Errorf("Los %d terminales de este cliente están ocupados: cierra alguno desde «Sesiones».", termMaxPerClient)
		}
	}
	sess, err := conn.NewSession()
	if err != nil {
		return nil, false, errors.New("No se pudo abrir la sesión: " + err.Error())
	}
	if err := sess.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}); err != nil {
		sess.Close()
		return nil, false, errors.New("El cliente no permitió un terminal: " + err.Error())
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		sess.Close()
		return nil, false, err
	}
	t := &termSess{srv: s, key: key, sid: sid, slot: slot, started: time.Now(), clientID: clientID, user: conn.User, sess: sess, stdin: stdin,
		persistent: persistent, done: make(chan struct{})}
	// Inactividad = ni teclas ni salida del programa: un build o un entrenamiento
	// que va imprimiendo no está inactivo. «Sin límite» se puede declarar al
	// abrir y cambiar con la sesión abierta.
	t.detachedAt = time.Now() // el plazo de gracia cuenta desde que se crea, hasta que se conecta una página
	t.unlimited.Store(s.termIdle == 0)
	if start.Unlimited != nil {
		t.unlimited.Store(*start.Unlimited)
	}
	t.touch()
	sess.Stdout, sess.Stderr = t, t
	if err := sess.Shell(); err != nil {
		sess.Close()
		return nil, false, errors.New("No se pudo iniciar el shell: " + err.Error())
	}
	t.release = conn.Acquire()
	if persistent {
		if s.terms.m == nil {
			s.terms.m = map[string]*termSess{}
		}
		s.terms.m[key] = t
	}
	s.log.Info("terminal abierto", "client", clientID, "user", conn.User, "persistente", persistent, "terminal", slot)
	go func() {
		err := sess.Wait()
		var ee *ssh.ExitError
		if err == nil || errors.As(err, &ee) || errors.Is(err, io.EOF) {
			t.end("exit", "")
			return
		}
		// La conexión SSH con el cliente se cortó (VM apagada o suspendida, red).
		t.end("ssh", "")
	}()
	go t.watch()
	return t, false, nil
}
