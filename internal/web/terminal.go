package web

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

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
	Client          store.Client
	User            string
	Addr            string
	DetachedMinutes int  // cuánto sobrevive la sesión sin página (0 = nada)
	IdleMinutes     int  // límite configurado (con la casilla sin marcar)
	Unlimited       bool // estado inicial de la casilla «Sin límite»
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
		DetachedMinutes: int(s.termDetach / time.Minute), IdleMinutes: int(s.idleLimit() / time.Minute), Unlimited: s.termIdle == 0})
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
	// Session (start): identificador de la sesión que la página quiere
	// reenganchar; vacío = sesión efímera que termina con el canal.
	Session string `json:"session,omitempty"`
	// Resumed (attached): true si se reengancharon a una sesión que ya existía.
	Resumed *bool `json:"resumed,omitempty"`
	// Take (start): retomar el terminal con ese número (desde la lista de
	// sesiones). Slot y Sid (attached): a qué terminal quedó conectada la página.
	Take int    `json:"take,omitempty"`
	Slot int    `json:"slot,omitempty"`
	Sid  string `json:"sid,omitempty"`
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
	att := &termAttach{ws: ws, ctx: ctx, gone: make(chan struct{})}

	// El primer mensaje fija el tamaño inicial y qué sesión se quiere.
	rctx, rc2 := context.WithTimeout(ctx, 15*time.Second)
	typ, data, err := ws.Read(rctx)
	rc2()
	var start ctrlMsg
	if err != nil || typ != websocket.MessageText || json.Unmarshal(data, &start) != nil || start.Type != "start" {
		ws.Close(websocket.StatusPolicyViolation, "se esperaba el mensaje de inicio")
		return
	}
	cols, rows := clampSize(start.Cols, 80), clampSize(start.Rows, 24)

	ts, resumed, err := s.openTermSession(conn, id, start, rows, cols)
	if err != nil {
		att.ctrl(ctrlMsg{Type: "error", Msg: err.Error()})
		ws.Close(websocket.StatusInternalError, "sesión")
		return
	}
	if resumed {
		_ = ts.sess.WindowChange(rows, cols) // fuerza el redibujado del programa
	}
	ts.attach(att, resumed)

	// navegador -> shell
	go func() {
		for {
			typ, data, err := ws.Read(ctx)
			if err != nil {
				ts.detach(att, "browser") // el navegador cerró o se cortó el canal
				return
			}
			conn.Touch()
			ts.touch()
			if typ == websocket.MessageBinary {
				if _, err := ts.stdin.Write(data); err != nil {
					ts.end("ssh", "")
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
				_ = ts.sess.WindowChange(clampSize(m.Rows, 24), clampSize(m.Cols, 80))
			case "keepalive":
				if m.Unlimited != nil {
					ts.unlimited.Store(*m.Unlimited)
				}
			}
		}
	}()

	// pings para mantener vivo el canal a través de proxies y detectar cortes.
	// Un corte desengancha la página; la sesión sigue viva si hay plazo de gracia.
	go func() {
		t := time.NewTicker(s.termPing)
		defer t.Stop()
		for {
			select {
			case <-att.gone:
				return
			case <-t.C:
				pctx, c := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pctx)
				c()
				if err != nil {
					ts.detach(att, "ping")
					return
				}
				// Latido visible para el navegador: si deja de llegar, la página
				// sabe que el canal murió aunque el sistema no lo haya avisado.
				att.ctrl(ctrlMsg{Type: "hb"})
			}
		}
	}()

	<-att.gone
	ws.Close(websocket.StatusNormalClosure, att.why())
}

// terminalSessions lista los terminales del cliente (JSON para la página).
func (s *Server) terminalSessions(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "cliente inválido", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(s.termList(id))
}

// terminalSessionClose cierra un terminal por su número.
func (s *Server) terminalSessionClose(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	slot, err := strconv.Atoi(r.PathValue("slot"))
	if !ok || err != nil {
		http.Error(w, "terminal inválido", http.StatusNotFound)
		return
	}
	s.terms.mu.Lock()
	t := s.terms.bySlot(id, slot)
	s.terms.mu.Unlock()
	if t == nil {
		http.Error(w, "ese terminal ya no existe", http.StatusNotFound)
		return
	}
	s.log.Info("terminal cerrado desde la lista", "client", id, "terminal", slot, "admin", remoteIP(r))
	t.end("closed", "")
	w.WriteHeader(http.StatusNoContent)
}
