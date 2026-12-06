package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"selene/internal/sshx/sshxtest"
)

// termSession abre un terminal por websocket y devuelve funciones para operar y observar.
type termSession struct {
	t     *testing.T
	c     *websocket.Conn
	ctx   context.Context
	out   chan string // salida binaria y mensajes de control (prefijo "ctrl:")
	dead  chan struct{}
	err   error // por qué terminó la lectura (motivo de cierre)
	mu    sync.Mutex
	all   strings.Builder // todo lo recibido, para comprobar mensajes de control
	start time.Time
}

func openTerm(t *testing.T, e *env, id int64, start map[string]any) *termSession {
	t.Helper()
	ts := httptest.NewServer(e.h)
	t.Cleanup(ts.Close)
	h := http.Header{}
	h.Set("Cookie", e.cookie.Name+"="+e.cookie.Value)
	h.Set("Origin", ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http")+"/clients/"+itoa(id)+"/terminal/ws", &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.CloseNow() })
	start["type"] = "start"
	b, _ := json.Marshal(start)
	c.Write(ctx, websocket.MessageText, b)
	s := &termSession{t: t, c: c, ctx: ctx, out: make(chan string, 1024), dead: make(chan struct{}), start: time.Now()}
	go func() {
		defer close(s.dead)
		for {
			typ, data, err := c.Read(ctx)
			if err != nil {
				s.err = err
				return
			}
			s.mu.Lock()
			s.all.Write(data)
			s.mu.Unlock()
			if typ == websocket.MessageText {
				s.out <- "ctrl:" + string(data)
			} else {
				s.out <- string(data)
			}
		}
	}()
	s.waitFor("bienvenido", 3*time.Second)
	return s
}

func (s *termSession) everything() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.all.String()
}

func (s *termSession) send(in string) { s.c.Write(s.ctx, websocket.MessageBinary, []byte(in)) }

func (s *termSession) ctrl(m map[string]any) {
	b, _ := json.Marshal(m)
	s.c.Write(s.ctx, websocket.MessageText, b)
}

func (s *termSession) waitFor(want string, d time.Duration) string {
	s.t.Helper()
	var acc strings.Builder
	deadline := time.After(d)
	for {
		select {
		case m := <-s.out:
			acc.WriteString(m)
			if strings.Contains(acc.String(), want) {
				return acc.String()
			}
		case <-s.dead:
			s.t.Fatalf("la sesión se cerró esperando %q (llegó %q)", want, acc.String())
		case <-deadline:
			s.t.Fatalf("no llegó %q en %v (llegó %q)", want, d, acc.String())
		}
	}
}

// closedWithin dice si la sesión se cierra dentro de d.
func (s *termSession) closedWithin(d time.Duration) bool {
	select {
	case <-s.dead:
		return true
	case <-time.After(d):
		return false
	}
}

func (s *termSession) alive() bool {
	select {
	case <-s.dead:
		return false
	default:
		return true
	}
}

func idleEnv(t *testing.T, idle time.Duration) (*env, int64) {
	t.Helper()
	e := newEnv(t)
	e.login()
	e.srv.termIdle = idle
	srv := sshxtest.New(t, "pw")
	return e, e.connected(srv)
}

func TestTerminalClosesWhenInactive(t *testing.T) {
	e, id := idleEnv(t, 500*time.Millisecond)
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24})
	// teclear reinicia el plazo: a los ~350 ms y a los ~700 ms sigue viva
	time.Sleep(350 * time.Millisecond)
	s.send("a")
	time.Sleep(350 * time.Millisecond)
	if !s.alive() {
		t.Fatal("teclear debe reiniciar el plazo de inactividad")
	}
	s.send("b")
	if !s.closedWithin(4 * time.Second) {
		t.Fatal("sin actividad la sesión debe cerrarse")
	}
	var sawMsg bool
	for len(s.out) > 0 {
		if m := <-s.out; strings.Contains(m, "inactividad") {
			sawMsg = true
		}
	}
	if !sawMsg {
		t.Error("debe explicar por qué se cerró")
	}
	if !strings.Contains(e.logs.String(), "terminal cerrado por inactividad") {
		t.Error("debe registrar el cierre")
	}
}

func TestTerminalOutputCountsAsActivity(t *testing.T) {
	// El programa imprime durante ~1,5 s sin que nadie teclee; con 500 ms de
	// plazo, si solo contaran las teclas la sesión caería a la mitad.
	e, id := idleEnv(t, 500*time.Millisecond)
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24})
	s.send("ticker")
	s.waitFor("tick", 2*time.Second)
	time.Sleep(1300 * time.Millisecond) // más del doble del plazo, con salida continua
	if !s.alive() {
		t.Fatal("la salida del programa cuenta como actividad: un build que imprime no está inactivo")
	}
	if !s.closedWithin(4 * time.Second) {
		t.Fatal("cuando la salida termina, la inactividad vuelve a contar")
	}
}

func TestTerminalUnlimitedDeclaredAtStartAndToggledLive(t *testing.T) {
	e, id := idleEnv(t, 300*time.Millisecond)
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24, "unlimited": true})
	time.Sleep(1200 * time.Millisecond) // 4 veces el plazo, sin actividad
	if !s.alive() {
		t.Fatal("una sesión declarada sin límite no debe cerrarse por inactividad")
	}
	s.send("sigo")
	s.waitFor("eco:sigo", 2*time.Second)

	// se vuelve a poner el límite con la sesión abierta
	f := false
	s.ctrl(map[string]any{"type": "keepalive", "unlimited": f})
	if !s.closedWithin(4 * time.Second) {
		t.Fatal("al quitar «sin límite» debe volver a regir el plazo")
	}
}

func TestTerminalUnlimitedCanBeSetAfterStartingLimited(t *testing.T) {
	e, id := idleEnv(t, 400*time.Millisecond)
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24})
	s.ctrl(map[string]any{"type": "keepalive", "unlimited": true}) // antes de que venza
	time.Sleep(1300 * time.Millisecond)
	if !s.alive() {
		t.Fatal("declarar sin límite durante la sesión debe evitar el cierre")
	}
	// un mensaje de control inválido o desconocido no debe romper nada
	s.ctrl(map[string]any{"type": "keepalive"})
	s.ctrl(map[string]any{"type": "otra-cosa"})
	s.send("ok")
	s.waitFor("eco:ok", 2*time.Second)
}

func TestTerminalPageReflectsConfig(t *testing.T) {
	for name, c := range map[string]struct {
		idle    time.Duration
		checked bool
		minutes string
	}{
		"con límite de 45 min":       {45 * time.Minute, false, `data-minutes="45"`},
		"sin límite por defecto (0)": {0, true, `data-minutes="30"`}, // al quitar la casilla rige el respaldo de 30
	} {
		e, id := idleEnv(t, c.idle)
		e.srv.termDetach = 0
		body := e.do("GET", "/clients/"+itoa(id)+"/terminal", nil, nil).Body.String()
		if got := strings.Contains(body, `id="unlimited" checked`); got != c.checked {
			t.Errorf("%s: casilla marcada=%v, esperaba %v", name, got, c.checked)
		}
		if !strings.Contains(body, c.minutes) {
			t.Errorf("%s: falta %s", name, c.minutes)
		}
		if !strings.Contains(body, "la sesión termina") || !strings.Contains(body, "tmux") {
			t.Errorf("%s: debe avisar que cerrar la pestaña termina la sesión", name)
		}
	}
}

func TestTerminalFallbackLimitAppliesWhenConfigIsUnlimitedAndCheckboxCleared(t *testing.T) {
	e, id := idleEnv(t, 0) // la configuración dice sin límite
	if got := e.srv.idleLimit(); got != terminalIdleFallback {
		t.Fatalf("respaldo: %v", got)
	}
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24}) // sin "unlimited": hereda la config
	time.Sleep(800 * time.Millisecond)
	if !s.alive() {
		t.Fatal("con la configuración en 0 la sesión nace sin límite")
	}
}

func TestTypingWithoutAnyOutputResetsTheDeadline(t *testing.T) {
	// Un programa que recibe teclas y no imprime nada (un prompt de contraseña,
	// un editor en modo silencioso): el plazo debe reiniciarse solo con la entrada.
	e, id := idleEnv(t, 500*time.Millisecond)
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24})
	s.send("mudo")
	for i := 0; i < 5; i++ { // 5 x 300 ms = 1,5 s, el triple del plazo, sin una sola salida
		time.Sleep(300 * time.Millisecond)
		s.send("x")
	}
	if !s.alive() {
		t.Fatal("teclear debe reiniciar el plazo aunque el programa no imprima nada")
	}
	if !s.closedWithin(4 * time.Second) {
		t.Fatal("al dejar de teclear la sesión debe cerrarse")
	}
}

func TestConnectingDoesNotFlashARedundantBanner(t *testing.T) {
	// La barra del terminal ya dice usuario y destino: un aviso verde "Conectado a..."
	// encima de ella solo le quita lugar al terminal.
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.sshClient()
	w := e.connect(id, srv, "pi", "pw")
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/terminal") {
		t.Fatalf("%d %s", w.Code, w.Header().Get("Location"))
	}
	if f := flashOf(w); f != "" {
		t.Errorf("conectar no debe dejar aviso, dejó %q", f)
	}
	body := e.do("GET", "/clients/"+itoa(id)+"/terminal", nil, nil).Body.String()
	if strings.Contains(body, `class="flash`) {
		t.Errorf("la página del terminal no debe mostrar avisos tras conectar:\n%s", body)
	}
	// una sola barra con usuario, destino, estado y accesos; el texto largo va en el desplegable
	for _, want := range []string{`class="term-bar"`, "pi</b>@127.0.0.1", `id="status"`, `id="unlimited"`, `class="term-help"`, `href="/clients/` + itoa(id) + `/files"`} {
		if !strings.Contains(body, want) {
			t.Errorf("falta %q en la barra del terminal", want)
		}
	}
	if strings.Contains(body, `class="crumb"`) || strings.Contains(body, "<h1>") {
		t.Error("la miga de pan y el título aparte ocupaban dos filas: ahora van en la barra")
	}
}

func closeReason(s *termSession) string {
	var ce websocket.CloseError
	if errors.As(s.err, &ce) {
		return ce.Reason
	}
	return "sin-motivo:" + fmt.Sprint(s.err)
}

// El navegador necesita saber por qué se cerró para decírselo al usuario.
func TestTerminalCloseReportsWhy(t *testing.T) {
	t.Run("inactividad", func(t *testing.T) {
		e, id := idleEnv(t, 300*time.Millisecond)
		s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24})
		if !s.closedWithin(4 * time.Second) {
			t.Fatal("debía cerrarse")
		}
		if r := closeReason(s); r != "idle" {
			t.Errorf("motivo = %q, quiero idle", r)
		}
	})
	t.Run("salida normal del shell", func(t *testing.T) {
		e, id := idleEnv(t, 0)
		s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24, "unlimited": true})
		s.send("exit\r")
		if !s.closedWithin(4 * time.Second) {
			t.Fatal("debía cerrarse")
		}
		if r := closeReason(s); r != "exit" {
			t.Errorf("motivo = %q, quiero exit", r)
		}
	})
	t.Run("conexion SSH cortada", func(t *testing.T) {
		e := newEnv(t)
		e.login()
		srv := sshxtest.New(t, "pw")
		id := e.connected(srv)
		s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24, "unlimited": true})
		srv.DropConnections()
		if !s.closedWithin(4 * time.Second) {
			t.Fatal("debía cerrarse")
		}
		if r := closeReason(s); r != "ssh" {
			t.Errorf("motivo = %q, quiero ssh", r)
		}
	})
}

// El latido permite a la página detectar un canal muerto en silencio.
func TestTerminalSendsHeartbeat(t *testing.T) {
	e, id := idleEnv(t, 0)
	e.srv.termPing = 80 * time.Millisecond
	s := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24, "unlimited": true})
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m := <-s.out:
			if strings.Contains(m, `"type":"hb"`) {
				return
			}
		case <-deadline:
			t.Fatal("no llegó ningún latido")
		}
	}
}
