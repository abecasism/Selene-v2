package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"selene/internal/store"
)

// El terminal usa xterm.js, que inserta una hoja de estilos propia en el DOM:
// la CSP general (style-src 'self') la bloquearía. Se relaja solo el estilo y
// solo en esta página; los scripts siguen restringidos a 'self'.
const terminalCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"

// terminalIdleFallback es el límite que rige cuando la configuración dice «sin
// límite» (0) y, aun así, se quita la casilla «Sin límite» en la página.
const terminalIdleFallback = 30 * time.Minute

type terminalPage struct {
	base
	Client      store.Client
	User        string
	Addr        string
	IdleMinutes int  // límite configurado (con la casilla sin marcar)
	Unlimited   bool // estado inicial de la casilla «Sin límite»
}

// idleLimit devuelve la inactividad que cierra un terminal cuando no es «sin límite».
func (s *Server) idleLimit() time.Duration {
	if s.termIdle > 0 {
		return s.termIdle
	}
	return terminalIdleFallback
}

func (s *Server) terminal(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Security-Policy", terminalCSP)
	s.render(w, "terminal", terminalPage{base: s.base(r, w, "Terminal "+c.IP, "clients"), Client: c, User: conn.User, Addr: conn.Addr,
		IdleMinutes: int(s.idleLimit() / time.Minute), Unlimited: s.termIdle == 0})
}

// wsOrigin exige un Origin presente y del mismo host: un websocket no está
// protegido por CSRF ni por SameSite frente a páginas de otros orígenes.
func wsOrigin(r *http.Request) bool {
	o := r.Header.Get("Origin")
	if o == "" {
		return false
	}
	return strings.TrimPrefix(strings.TrimPrefix(o, "https://"), "http://") == r.Host
}

type ctrlMsg struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
	Msg  string `json:"msg,omitempty"`
	// Unlimited (start y keepalive): declara la sesión sin límite de inactividad.
	Unlimited *bool `json:"unlimited,omitempty"`
}

func clampSize(v, def int) int {
	if v < 1 || v > 1000 {
		return def
	}
	return v
}

func (s *Server) terminalWS(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "cliente inválido", http.StatusNotFound)
		return
	}
	if !wsOrigin(r) {
		http.Error(w, "origen no permitido", http.StatusForbidden)
		return
	}
	conn, ok := s.ssh.Get(id)
	if !ok {
		http.Error(w, "sin conexión SSH", http.StatusConflict)
		return
	}
	// Una sesión interactiva no puede cortarla el timeout general del servidor.
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{OriginPatterns: []string{r.Host}})
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(1 << 16)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	sendCtrl := func(m ctrlMsg) {
		b, _ := json.Marshal(m)
		wctx, c := context.WithTimeout(ctx, 5*time.Second)
		defer c()
		_ = ws.Write(wctx, websocket.MessageText, b)
	}

	// El primer mensaje fija el tamaño inicial del terminal.
	rctx, rc2 := context.WithTimeout(ctx, 15*time.Second)
	typ, data, err := ws.Read(rctx)
	rc2()
	var start ctrlMsg
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &start) != nil || start.Type != "start" {
		ws.Close(websocket.StatusPolicyViolation, "se esperaba el mensaje de inicio")
		return
	}
	cols, rows := clampSize(start.Cols, 80), clampSize(start.Rows, 24)

	sess, err := conn.NewSession()
	if err != nil {
		sendCtrl(ctrlMsg{Type: "error", Msg: "No se pudo abrir la sesión: " + err.Error()})
		ws.Close(websocket.StatusInternalError, "sesión")
		return
	}
	defer sess.Close()
	if err := sess.RequestPty("xterm-256color", rows, cols, ssh.TerminalModes{ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400}); err != nil {
		sendCtrl(ctrlMsg{Type: "error", Msg: "El cliente no permitió un terminal: " + err.Error()})
		ws.Close(websocket.StatusInternalError, "pty")
		return
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		return
	}
	// Inactividad = ni teclas ni salida del programa: un build o un entrenamiento
	// que va imprimiendo no está inactivo. «Sin límite» se puede declarar al
	// abrir y cambiar con la sesión abierta.
	var unlimited atomic.Bool
	unlimited.Store(s.termIdle == 0)
	if start.Unlimited != nil {
		unlimited.Store(*start.Unlimited)
	}
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	out := wsWriter{ctx: ctx, ws: ws, touch: touch}
	sess.Stdout, sess.Stderr = out, out
	if err := sess.Shell(); err != nil {
		sendCtrl(ctrlMsg{Type: "error", Msg: "No se pudo iniciar el shell: " + err.Error()})
		ws.Close(websocket.StatusInternalError, "shell")
		return
	}
	release := conn.Acquire()
	defer release()
	s.log.Info("terminal abierto", "client", id, "user", conn.User, "admin", remoteIP(r))
	defer s.log.Info("terminal cerrado", "client", id, "user", conn.User)

	// Por qué se cierra el canal: el navegador lo muestra en la barra. El
	// primero que llama a finish fija el motivo.
	done := make(chan struct{})
	var once sync.Once
	var reason string
	finish := func(why string) { once.Do(func() { reason = why; close(done) }) }

	// shell -> navegador termina cuando la sesión SSH termina
	go func() {
		err := sess.Wait()
		var ee *ssh.ExitError
		if err == nil || errors.As(err, &ee) || errors.Is(err, io.EOF) {
			sendCtrl(ctrlMsg{Type: "exit"})
			finish("exit")
			return
		}
		// La conexión SSH con el cliente se cortó (VM apagada o suspendida, red).
		finish("ssh")
	}()

	// navegador -> shell
	go func() {
		defer finish("browser")
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				return // el navegador cerró o se cortó el canal
			}
			conn.Touch()
			touch()
			if typ == websocket.MessageBinary {
				if _, err := stdin.Write(data); err != nil {
					finish("ssh")
					return
				}
				continue
			}
			var m ctrlMsg
			if json.Unmarshal(data, &m) != nil {
				continue
			}
			switch m.Type {
			case "resize":
				_ = sess.WindowChange(clampSize(m.Rows, 24), clampSize(m.Cols, 80))
			case "keepalive":
				if m.Unlimited != nil {
					unlimited.Store(*m.Unlimited)
				}
			}
		}
	}()

	// cierre por inactividad (si la sesión no es «sin límite»)
	go func() {
		limit := s.idleLimit()
		tick := min(30*time.Second, max(limit/4, 20*time.Millisecond))
		t := time.NewTicker(tick)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if !unlimited.Load() && time.Since(time.Unix(0, last.Load())) > limit {
					s.log.Info("terminal cerrado por inactividad", "client", id, "user", conn.User)
					sendCtrl(ctrlMsg{Type: "error", Msg: "Sesión cerrada por inactividad (" + limit.Round(time.Second).String() + " sin teclas ni salida). Puedes activar «Sin límite» antes de la próxima."})
					finish("idle")
					return
				}
			}
		}
	}()

	// pings para mantener vivo el canal a través de proxies y detectar cortes
	go func() {
		t := time.NewTicker(s.termPing)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				pctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pctx)
				c()
				if err != nil {
					finish("ping")
					return
				}
				// Latido visible para el navegador: si deja de llegar, la página
				// sabe que el canal murió aunque el sistema no lo haya avisado.
				sendCtrl(ctrlMsg{Type: "hb"})
			}
		}
	}()

	<-done
	ws.Close(websocket.StatusNormalClosure, reason)
}

// wsWriter envía la salida del shell como mensajes binarios.
type wsWriter struct {
	ctx   context.Context
	ws    *websocket.Conn
	touch func() // marca actividad: la salida del programa también cuenta
}

func (w wsWriter) Write(p []byte) (int, error) {
	w.touch()
	ctx, cancel := context.WithTimeout(w.ctx, 10*time.Second)
	defer cancel()
	if err := w.ws.Write(ctx, websocket.MessageBinary, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

var _ = strconv.Itoa
