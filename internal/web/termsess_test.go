package web

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/coder/websocket"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const sidA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const sidB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

// detachEnv: terminal con sesiones reenganchables (detach = plazo de gracia).
func detachEnv(t *testing.T, idle, detach time.Duration) (*env, int64) {
	e, id := idleEnv(t, idle)
	e.srv.termDetach = detach
	return e, id
}

func waitLog(t *testing.T, e *env, want string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(e.logs.String(), want) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("no apareció %q en el log:\n%s", want, e.logs.String())
}

func start(sid string) map[string]any {
	return map[string]any{"cols": 80, "rows": 24, "unlimited": true, "session": sid}
}

// Lo central: la página se cae y la sesión sigue; al volver, se reengancha con lo que se perdió.
func TestTerminalSessionSurvivesDisconnectAndReplays(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	e.srv.termPing = time.Hour
	a := openTerm(t, e, id, start(sidA))
	if !strings.Contains(a.everything(), `"resumed":false`) {
		t.Errorf("la primera conexión es sesión nueva: %s", a.everything())
	}
	a.send("hola")
	a.waitFor("eco:hola", 3*time.Second)
	a.send("ticker") // imprime mientras no hay página conectada
	a.c.CloseNow()
	waitLog(t, e, "terminal desconectado", 3*time.Second)
	time.Sleep(1800 * time.Millisecond) // el ticker termina estando desconectado

	b := openTerm(t, e, id, start(sidA))
	all := b.everything()
	if !strings.Contains(all, `"resumed":true`) {
		t.Fatalf("debía reengancharse a la sesión existente: %s", all)
	}
	got := b.everything()
	if !strings.Contains(got, "eco:hola") {
		t.Errorf("debe reenviar lo que ya se había visto: %q", got)
	}
	if n := strings.Count(got, "tick"); n < 10 {
		t.Errorf("la salida producida sin página debe reenviarse: %d ticks", n)
	}
	// y sigue siendo el mismo shell, que responde
	b.send("otra")
	b.waitFor("eco:otra", 2*time.Second)
	if strings.Count(e.logs.String(), "terminal abierto") != 1 {
		t.Errorf("no debe abrir un shell nuevo:\n%s", e.logs.String())
	}
}

func TestTerminalDifferentSessionIDsAreIndependent(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(sidA))
	a.send("soy-a")
	a.waitFor("eco:soy-a", 2*time.Second)
	b := openTerm(t, e, id, start(sidB))
	if !strings.Contains(b.everything(), `"resumed":false`) {
		t.Error("otro identificador es otra sesión")
	}
	if strings.Contains(b.everything(), "soy-a") {
		t.Error("una sesión no debe ver la salida de la otra")
	}
}

func TestTerminalWithoutSessionIDDiesWithTheChannel(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, map[string]any{"cols": 80, "rows": 24, "unlimited": true})
	a.c.CloseNow()
	waitLog(t, e, "terminal cerrado", 3*time.Second)
	e.srv.terms.mu.Lock()
	n := len(e.srv.terms.m)
	e.srv.terms.mu.Unlock()
	if n != 0 {
		t.Errorf("una sesión efímera no debe quedar registrada: %d", n)
	}
}

func TestTerminalDetachDisabledKeepsOldBehaviour(t *testing.T) {
	e, id := detachEnv(t, 0, 0)
	a := openTerm(t, e, id, start(sidA))
	a.c.CloseNow()
	waitLog(t, e, "terminal cerrado", 3*time.Second)
	b := openTerm(t, e, id, start(sidA))
	if !strings.Contains(b.everything(), `"resumed":false`) {
		t.Error("con el plazo en 0 no hay reenganche")
	}
}

func TestTerminalDetachedSessionExpires(t *testing.T) {
	e, id := detachEnv(t, 0, 400*time.Millisecond)
	a := openTerm(t, e, id, start(sidA))
	a.c.CloseNow()
	waitLog(t, e, `motivo=expired`, 5*time.Second)
	b := openTerm(t, e, id, start(sidA))
	if !strings.Contains(b.everything(), `"resumed":false`) {
		t.Error("vencida la sesión, se abre una nueva")
	}
}

// El límite de inactividad no corre sin página: manda el plazo de gracia, y al
// volver el reloj de inactividad empieza de cero.
func TestTerminalIdleClockDoesNotRunWhileDetached(t *testing.T) {
	e, id := detachEnv(t, 300*time.Millisecond, time.Minute)
	m := start(sidA)
	m["unlimited"] = false
	a := openTerm(t, e, id, m)
	a.send("x")
	a.c.CloseNow()
	waitLog(t, e, "terminal desconectado", 3*time.Second)
	time.Sleep(1200 * time.Millisecond) // 4 veces el límite de inactividad
	b := openTerm(t, e, id, m)
	if !strings.Contains(b.everything(), `"resumed":true`) {
		t.Fatal("la inactividad no debe matar una sesión sin página")
	}
	if !b.alive() {
		t.Fatal("tras volver no debe cerrarse de inmediato")
	}
	if !b.closedWithin(4 * time.Second) {
		t.Fatal("con página conectada, la inactividad sí cierra")
	}
	if r := closeReason(b); r != "idle" {
		t.Errorf("motivo = %q", r)
	}
}

// Dos páginas con la misma sesión (pestaña duplicada): gana la última y la otra lo sabe.
func TestTerminalSecondPageTakesOver(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(sidA))
	b := openTerm(t, e, id, start(sidA))
	if !a.closedWithin(3 * time.Second) {
		t.Fatal("la página desplazada debe cerrarse")
	}
	if r := closeReason(a); r != "taken" {
		t.Errorf("motivo = %q, quiero taken", r)
	}
	b.send("sigo")
	b.waitFor("eco:sigo", 2*time.Second)
}

func TestTerminalSessionEndsWhenShellExitsAndCannotBeResumed(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(sidA))
	a.send("exit\r")
	if !a.closedWithin(3*time.Second) || closeReason(a) != "exit" {
		t.Fatalf("debía cerrarse con exit: %q", closeReason(a))
	}
	b := openTerm(t, e, id, start(sidA))
	if !strings.Contains(b.everything(), `"resumed":false`) {
		t.Error("una sesión terminada no se reengancha")
	}
}

func TestTerminalRejectsMalformedSessionID(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start("../../x"))
	a.c.CloseNow()
	waitLog(t, e, "terminal cerrado", 3*time.Second) // se trató como efímera
}

func TestTerminalLimitsSessionsPerClient(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	for i := 0; i < termMaxPerClient; i++ {
		openTerm(t, e, id, start(fmt.Sprintf("%032x", i+1)))
	}
	ts := httptestTerm(t, e, id, start(fmt.Sprintf("%032x", 99)))
	if !strings.Contains(ts, "están ocupados") {
		t.Errorf("debe rechazar la sesión de más: %q", ts)
	}
}

// httptestTerm abre un terminal y devuelve lo primero que dice el servidor
// (para sesiones que no llegan a abrirse y por eso no muestran "bienvenido").
func httptestTerm(t *testing.T, e *env, id int64, st map[string]any) string {
	t.Helper()
	srv := httptest.NewServer(e.h)
	t.Cleanup(srv.Close)
	h := http.Header{}
	h.Set("Cookie", e.cookie.Name+"="+e.cookie.Value)
	h.Set("Origin", srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/clients/"+itoa(id)+"/terminal/ws", &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	st["type"] = "start"
	b, _ := json.Marshal(st)
	c.Write(ctx, websocket.MessageText, b)
	var got strings.Builder
	for {
		_, data, err := c.Read(ctx)
		if err != nil {
			return got.String()
		}
		got.Write(data)
	}
}

func (e *env) termList(id int64) []termInfo {
	e.t.Helper()
	w := e.do("GET", "/clients/"+itoa(id)+"/terminal/sessions", nil, nil)
	if w.Code != 200 {
		e.t.Fatalf("lista: %d", w.Code)
	}
	var out []termInfo
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func TestTerminalSlotsAreAssignedLowestFreeFirst(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(fmt.Sprintf("%032x", 1)))
	b := openTerm(t, e, id, start(fmt.Sprintf("%032x", 2)))
	c := openTerm(t, e, id, start(fmt.Sprintf("%032x", 3)))
	for i, s := range []*termSession{a, b, c} {
		if want := fmt.Sprintf(`"slot":%d`, i+1); !strings.Contains(s.everything(), want) {
			t.Errorf("sesión %d: falta %s en %s", i+1, want, s.everything())
		}
	}
	// se cierra la 2: la próxima pestaña ocupa ese hueco, no el 4
	if w := e.post("/clients/"+itoa(id)+"/terminal/sessions/2/close", nil); w.Code != 204 {
		t.Fatalf("cerrar: %d", w.Code)
	}
	d := openTerm(t, e, id, start(fmt.Sprintf("%032x", 4)))
	if !strings.Contains(d.everything(), `"slot":2`) {
		t.Errorf("debía tomar el hueco libre 2: %s", d.everything())
	}
}

func TestTerminalListShowsStateAndExpiry(t *testing.T) {
	e, id := detachEnv(t, 0, 10*time.Minute)
	a := openTerm(t, e, id, start(fmt.Sprintf("%032x", 1)))
	openTerm(t, e, id, start(fmt.Sprintf("%032x", 2)))
	a.c.CloseNow()
	waitLog(t, e, "terminal desconectado", 3*time.Second)
	l := e.termList(id)
	if len(l) != 2 || l[0].Slot != 1 || l[1].Slot != 2 {
		t.Fatalf("lista: %+v", l)
	}
	if l[0].Attached || l[0].ExpiresIn < 500 || l[0].ExpiresIn > 600 {
		t.Errorf("la 1 está sin página y vence en ~10 min: %+v", l[0])
	}
	if !l[1].Attached || l[1].ExpiresIn != 0 {
		t.Errorf("la 2 tiene página: %+v", l[1])
	}
	if len(e.termList(id+100)) != 0 {
		t.Error("la lista es por cliente")
	}
}

func TestTerminalCloseFromListEndsItAndTellsThePage(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(sidA))
	base := "/clients/" + itoa(id) + "/terminal/sessions/1/close"
	if w := e.do("POST", base, nil, nil); w.Code != 403 {
		t.Fatalf("sin CSRF debe rechazarse: %d", w.Code)
	}
	if len(e.termList(id)) != 1 {
		t.Fatal("sin CSRF no debe cerrar nada")
	}
	if w := e.post("/clients/"+itoa(id)+"/terminal/sessions/7/close", nil); w.Code != 404 {
		t.Errorf("terminal inexistente: %d", w.Code)
	}
	if w := e.post(base, nil); w.Code != 204 {
		t.Fatalf("cerrar: %d", w.Code)
	}
	if !a.closedWithin(3*time.Second) || closeReason(a) != "closed" {
		t.Errorf("la página conectada debe enterarse: %q", closeReason(a))
	}
	if len(e.termList(id)) != 0 {
		t.Error("debe quedar libre")
	}
}

// Retomar un terminal por su número desde otra pestaña (la original se cerró).
func TestTerminalTakeResumesBySlotAndAdoptsItsID(t *testing.T) {
	e, id := detachEnv(t, 0, time.Minute)
	a := openTerm(t, e, id, start(sidA))
	a.send("secreto")
	a.waitFor("eco:secreto", 2*time.Second)
	a.c.CloseNow() // "se cerró la pestaña": su identificador se pierde
	waitLog(t, e, "terminal desconectado", 3*time.Second)

	m := start(sidB)
	m["take"] = 1
	b := openTerm(t, e, id, m)
	all := b.everything()
	if !strings.Contains(all, `"resumed":true`) || !strings.Contains(all, `"sid":"`+sidA+`"`) || !strings.Contains(all, "eco:secreto") {
		t.Fatalf("debía retomar el terminal 1 y entregar su identificador: %s", all)
	}
	if n := len(e.termList(id)); n != 1 {
		t.Errorf("no debe abrir un terminal nuevo: %d", n)
	}
	// uno que no existe
	m2 := start(sidB)
	m2["take"] = 5
	if got := httptestTerm(t, e, id, m2); !strings.Contains(got, "ya no existe") {
		t.Errorf("take de un terminal inexistente: %q", got)
	}
}

// «Sin límite» es de la sesión: refrescar, duplicar la pestaña o retomar la
// muestran como estaba, aunque la página nueva arranque con la casilla por defecto.
func TestTerminalUnlimitedStateBelongsToTheSession(t *testing.T) {
	e, id := detachEnv(t, 400*time.Millisecond, time.Minute)
	m := start(sidA)
	m["unlimited"] = true
	a := openTerm(t, e, id, m)
	a.c.CloseNow()
	waitLog(t, e, "terminal desconectado", 3*time.Second)

	m2 := start(sidA)
	m2["unlimited"] = false // una página recién cargada arranca con la casilla por defecto
	b := openTerm(t, e, id, m2)
	if !strings.Contains(b.everything(), `"resumed":true`) || !strings.Contains(b.everything(), `"unlimited":true`) {
		t.Fatalf("debe informar que la sesión sigue sin límite: %s", b.everything())
	}
	if b.closedWithin(1500 * time.Millisecond) {
		t.Fatal("sin límite: la inactividad no debe cerrarla (la casilla de la página nueva no manda)")
	}
	// se quita la casilla en vivo y se refresca: debe volver destildada
	b.ctrl(map[string]any{"type": "keepalive", "unlimited": false})
	time.Sleep(100 * time.Millisecond)
	b.c.CloseNow()
	waitLog(t, e, "terminal desconectado", 3*time.Second)
	m3 := start(sidA)
	m3["take"] = 1
	m3["unlimited"] = true
	c := openTerm(t, e, id, m3)
	if !strings.Contains(c.everything(), `"unlimited":false`) {
		t.Errorf("tras quitar la casilla debe volver destildada: %s", c.everything())
	}
}
