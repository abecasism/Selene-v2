package web

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"selene/internal/config"
	"selene/internal/policy"
	"selene/internal/store"
)

// lockedBuf es un búfer seguro para varias goroutines: el servidor escribe sus
// logs desde goroutines propias (sincronizaciones, terminal) mientras el test lee.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type env struct {
	t       *testing.T
	srv     *Server
	h       http.Handler
	st      *store.Store
	logs    *lockedBuf
	syncs   atomic.Int32
	hostDir string
	host    string // cabecera Host de las peticiones de prueba
	// sesión
	cookie *http.Cookie
	csrf   string
}

func newEnv(t *testing.T) *env { return newEnvWith(t, nil) }

// newEnvWith permite ajustar la configuración antes de crear el servidor.
func newEnvWith(t *testing.T, tweak func(*config.Config)) *env {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	e := &env{t: t, st: st, logs: &lockedBuf{}}
	cfg := config.Default()
	cfg.SSH.Dir = t.TempDir()
	cfg.Sync.HostDir = t.TempDir()
	e.hostDir = cfg.Sync.HostDir
	e.host = "macgtw.test"
	if tweak != nil {
		tweak(&cfg)
	}
	srv, err := New(st, cfg, slog.New(slog.NewTextHandler(e.logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	srv.insecure = true
	srv.sync = func() error { e.syncs.Add(1); return nil }
	e.srv, e.h = srv, srv.Handler()
	if err := SetPassword(st, "una-clave-larga-123"); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) do(method, path string, form url.Values, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	r := httptest.NewRequest(method, path, body)
	r.RemoteAddr = "10.90.0.12:5555"
	r.Host = e.host
	if form != nil {
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if e.cookie != nil {
		r.AddCookie(e.cookie)
	}
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

// login inicia sesión y guarda cookie y token CSRF (leído de una página).
func (e *env) login() {
	e.t.Helper()
	w := e.do("POST", "/login", url.Values{"password": {"una-clave-larga-123"}}, nil)
	if w.Code != http.StatusSeeOther {
		e.t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			e.cookie = c
		}
	}
	if e.cookie == nil {
		e.t.Fatal("sin cookie de sesión")
	}
	page := e.do("GET", "/clients", nil, nil).Body.String()
	m := regexp.MustCompile(`X-CSRF-Token":"([^"]+)"`).FindStringSubmatch(page)
	if m == nil {
		e.t.Fatalf("no encontré el token CSRF en:\n%s", page)
	}
	e.csrf = m[1]
}

func (e *env) post(path string, form url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	if form == nil {
		form = url.Values{}
	}
	form.Set("csrf", e.csrf)
	return e.do("POST", path, form, nil)
}

func (e *env) client(mac, ip, host string) int64 {
	e.t.Helper()
	id, err := e.st.UpsertClient(mac, ip, host, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func TestRequiresLogin(t *testing.T) {
	e := newEnv(t)
	for _, p := range []string{"/clients", "/events", "/templates", "/ports", "/clients/1", "/events/rows"} {
		if w := e.do("GET", p, nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
			t.Errorf("%s sin sesión: %d %s", p, w.Code, w.Header().Get("Location"))
		}
	}
	w := e.do("GET", "/events/rows", nil, map[string]string{"HX-Request": "true"})
	if w.Code != http.StatusUnauthorized || w.Header().Get("HX-Redirect") != "/login" {
		t.Errorf("htmx sin sesión: %d %v", w.Code, w.Header())
	}
}

func TestLoginAndRateLimit(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < maxFails; i++ {
		if w := e.do("POST", "/login", url.Values{"password": {"mala"}}, nil); w.Code != http.StatusUnauthorized {
			t.Fatalf("intento %d: %d", i, w.Code)
		}
	}
	// bloqueado: ni con la contraseña correcta
	if w := e.do("POST", "/login", url.Values{"password": {"una-clave-larga-123"}}, nil); w.Code != http.StatusTooManyRequests {
		t.Fatalf("debe bloquear: %d", w.Code)
	}
	e2 := newEnv(t)
	e2.login() // otro entorno: la contraseña correcta funciona
}

func TestSessionTamperingAndExpiry(t *testing.T) {
	e := newEnv(t)
	e.login()
	good := e.cookie.Value
	e.cookie.Value = good[:len(good)-2] + "xx"
	if w := e.do("GET", "/clients", nil, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("firma alterada debe rechazarse: %d", w.Code)
	}
	e.cookie.Value = good
	if w := e.do("GET", "/clients", nil, nil); w.Code != 200 {
		t.Fatalf("la buena debe funcionar: %d", w.Code)
	}
	e.srv.now = func() time.Time { return time.Now().Add(sessionTTL + time.Minute) }
	if w := e.do("GET", "/clients", nil, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("sesión vencida debe rechazarse: %d", w.Code)
	}
	// cambiar la contraseña invalida las sesiones abiertas
	e.srv.now = time.Now
	if err := SetPassword(e.st, "otra-clave-larga-456"); err != nil {
		t.Fatal(err)
	}
	if w := e.do("GET", "/clients", nil, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("tras cambiar la contraseña la sesión debe invalidarse: %d", w.Code)
	}
}

func TestCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	path := "/clients/" + itoa(id) + "/state"
	if w := e.do("POST", path, url.Values{"state": {"enabled"}}, nil); w.Code != http.StatusForbidden {
		t.Errorf("sin token: %d", w.Code)
	}
	if w := e.do("POST", path, url.Values{"state": {"enabled"}, "csrf": {"falso"}}, nil); w.Code != http.StatusForbidden {
		t.Errorf("token falso: %d", w.Code)
	}
	if w := e.do("POST", path, url.Values{"state": {"enabled"}, "csrf": {e.csrf}}, map[string]string{"Origin": "https://evil.example"}); w.Code != http.StatusForbidden {
		t.Errorf("otro origen: %d", w.Code)
	}
	if w := e.do("POST", path, url.Values{"state": {"enabled"}, "csrf": {e.csrf}}, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("cross-site: %d", w.Code)
	}
	if e.syncs.Load() != 0 {
		t.Fatal("nada rechazado debe sincronizar")
	}
	if w := e.post(path, url.Values{"state": {"enabled"}}); w.Code != http.StatusSeeOther {
		t.Fatalf("con token: %d %s", w.Code, w.Body)
	}
	if c, _ := e.st.GetClient(id); c.State != store.StateEnabled || e.syncs.Load() != 1 {
		t.Fatalf("estado %v, syncs %d", c.State, e.syncs.Load())
	}
	// el header de htmx también vale
	if w := e.do("POST", path, url.Values{"state": {"disabled"}}, map[string]string{"X-CSRF-Token": e.csrf}); w.Code != http.StatusSeeOther {
		t.Fatalf("token por header: %d", w.Code)
	}
	if c, _ := e.st.GetClient(id); c.State != store.StateDisabled {
		t.Fatalf("debe estar deshabilitado: %v", c.State)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t)
	w := e.do("GET", "/login", nil, nil)
	for _, h := range []string{"Content-Security-Policy", "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy"} {
		if w.Header().Get(h) == "" {
			t.Errorf("falta %s", h)
		}
	}
	if got := w.Header().Get("Referrer-Policy"); got != "same-origin" {
		t.Errorf("Referrer-Policy=%q: con no-referrer los navegadores mandan Origin: null en los POST y el login falla", got)
	}
	// Origin "null" (iframe aislado, no-referrer) debe seguir rechazándose.
	e.login()
	if w := e.do("POST", "/logout", url.Values{"csrf": {e.csrf}}, map[string]string{"Origin": "null"}); w.Code != http.StatusForbidden {
		t.Errorf("Origin null debe rechazarse: %d", w.Code)
	}
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Error("CSP debe restringir scripts a 'self'")
	}
}

func itoa(n int64) string {
	return strconv.FormatInt(n, 10)
}

func TestRuleFromBlockedEvent(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.st.SetState(cid, store.StateEnabled)
	// historial: google bloqueado, github permitido
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: "www.google.com", Level: policy.LevelDefault})
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: "maps.google.com", Level: policy.LevelDefault})
	evs, _ := e.st.ListEvents(store.EventFilter{ClientID: cid})
	var google store.Event
	for _, ev := range evs {
		if ev.Domain == "www.google.com" {
			google = ev
		}
	}
	base := "/events/" + itoa(google.ID)

	// panel
	w := e.do("GET", base+"/rule", nil, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `value="www.google.com"`) || !strings.Contains(w.Body.String(), `<option value="allow" selected>`) {
		t.Fatalf("panel: %d\n%s", w.Code, w.Body)
	}
	// htmx hereda hx-target del formulario: sin un destino propio, la vista
	// previa reemplazaría todo el panel y destruiría el formulario.
	if !strings.Contains(w.Body.String(), `id="preview" class="preview" hx-target="this"`) {
		t.Errorf("la vista previa debe declarar su propio hx-target:\n%s", w.Body)
	}
	if !strings.Contains(w.Body.String(), `<option value="*.google.com">`) {
		t.Errorf("debe sugerir el comodín de subdominios:\n%s", w.Body)
	}

	// vista previa: *.google.com cambia los dos eventos
	w = e.post(base+"/preview", url.Values{"owner": {"c"}, "action": {"allow"}, "pattern": {"*.google.com"}})
	if !strings.Contains(w.Body.String(), "cambiaría el resultado de 2 de los 2") {
		t.Fatalf("preview: %s", w.Body)
	}
	// vista previa de la regla exacta: solo uno
	w = e.post(base+"/preview", url.Values{"owner": {"c"}, "action": {"allow"}, "pattern": {"www.google.com"}})
	if !strings.Contains(w.Body.String(), "de 1 de los 2") && !strings.Contains(w.Body.String(), "resultado de 1 de los 2") {
		t.Fatalf("preview exacta: %s", w.Body)
	}

	// crear
	before := e.syncs.Load()
	w = e.post(base+"/rule", url.Values{"owner": {"c"}, "action": {"allow"}, "pattern": {"*.google.com"}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "creada") || w.Header().Get("HX-Trigger") != "refreshEvents" {
		t.Fatalf("crear: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	rs, _ := e.st.Rules(store.Owner{ClientID: cid})
	if len(rs) != 1 || rs[0].Pattern != "*.google.com" || rs[0].Action != policy.Allow {
		t.Fatalf("reglas: %+v", rs)
	}
	if e.syncs.Load() != before+1 {
		t.Fatal("debe sincronizar el firewall")
	}
}

func TestRuleFromConnEventDefaultsToPortScopedIP(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "conn", DstIP: "1.1.1.1", Proto: "tcp", Port: 443, Level: policy.LevelDefault})
	evs, _ := e.st.ListEvents(store.EventFilter{})
	w := e.do("GET", "/events/"+itoa(evs[0].ID)+"/rule", nil, nil)
	b := w.Body.String()
	if !strings.Contains(b, `name="pattern" value="1.1.1.1"`) || !strings.Contains(b, `name="port" value="443"`) || !strings.Contains(b, `<option selected>tcp</option>`) {
		t.Fatalf("debe proponer IP + tcp + 443 (mínimo privilegio):\n%s", b)
	}
	if !strings.Contains(b, `value="1.1.1.0/24"`) {
		t.Errorf("debe sugerir el /24:\n%s", b)
	}
}

func TestRuleFromEventValidation(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: "x.com", Level: policy.LevelDefault})
	evs, _ := e.st.ListEvents(store.EventFilter{})
	path := "/events/" + itoa(evs[0].ID) + "/rule"
	tid, _ := e.st.CreateTemplate("ajena", "") // existe pero NO asignada al cliente

	cases := map[string]url.Values{
		"plantilla no asignada": {"owner": {"t" + itoa(tid)}, "action": {"allow"}, "pattern": {"x.com"}},
		"dueño inválido":        {"owner": {"zzz"}, "action": {"allow"}, "pattern": {"x.com"}},
		"patrón inválido":       {"owner": {"c"}, "action": {"allow"}, "pattern": {"a..com"}},
		"acción inválida":       {"owner": {"c"}, "action": {"drop"}, "pattern": {"x.com"}},
		"dominio con puerto":    {"owner": {"c"}, "action": {"allow"}, "pattern": {"x.com"}, "proto": {"tcp"}, "port": {"80"}},
		"puerto inválido":       {"owner": {"c"}, "action": {"allow"}, "pattern": {"1.2.3.4"}, "proto": {"tcp"}, "port": {"99999"}},
	}
	for name, f := range cases {
		before := e.syncs.Load()
		w := e.post(path, f)
		if !strings.Contains(w.Body.String(), `flash err`) {
			t.Errorf("%s: debe mostrar error:\n%s", name, w.Body)
		}
		if e.syncs.Load() != before {
			t.Errorf("%s: no debe sincronizar", name)
		}
	}
	if rs, _ := e.st.Rules(store.Owner{ClientID: cid}); len(rs) != 0 {
		t.Fatalf("ninguna regla debió crearse: %+v", rs)
	}
	if rs, _ := e.st.Rules(store.Owner{TemplateID: tid}); len(rs) != 0 {
		t.Fatalf("la plantilla ajena no debió recibir reglas: %+v", rs)
	}
	// asignada sí se puede
	e.st.AssignTemplate(cid, tid)
	w := e.post(path, url.Values{"owner": {"t" + itoa(tid)}, "action": {"block"}, "pattern": {"x.com"}})
	if !strings.Contains(w.Body.String(), "creada") {
		t.Fatalf("plantilla asignada debe aceptarse:\n%s", w.Body)
	}
}

func TestPublishedPorts(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	if w := e.post("/ports", url.Values{"client": {itoa(cid)}, "proto": {"tcp"}, "host_port": {"8443"}, "client_port": {"80"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	if rows, _ := e.st.ListPublished(); len(rows) != 0 {
		t.Fatal("no debe publicar un puerto de administración")
	}
	if w := e.post("/ports", url.Values{"client": {itoa(cid)}, "proto": {"tcp"}, "host_port": {"2222"}, "client_port": {"22"}}); w.Code != http.StatusSeeOther {
		t.Fatal(w.Code)
	}
	rows, _ := e.st.ListPublished()
	if len(rows) != 1 || rows[0].HostPort != 2222 {
		t.Fatalf("%+v", rows)
	}
	// puerto repetido
	e.post("/ports", url.Values{"client": {itoa(cid)}, "proto": {"tcp"}, "host_port": {"2222"}, "client_port": {"23"}})
	if rows, _ := e.st.ListPublished(); len(rows) != 1 {
		t.Fatalf("el puerto repetido no debe crearse: %+v", rows)
	}
	e.post("/ports/"+itoa(rows[0].ID)+"/toggle", url.Values{"enabled": {"0"}})
	if rows, _ := e.st.ListPublished(); rows[0].Enabled {
		t.Fatal("debe quedar desactivado")
	}
}

func TestBackRedirectIsInternalOnly(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	for _, back := range []string{"https://evil.example/", "//evil.example", `/\evil.example`} {
		w := e.post("/clients/"+itoa(cid)+"/state", url.Values{"state": {"enabled"}, "back": {back}})
		if loc := w.Header().Get("Location"); loc != "/clients" {
			t.Errorf("back=%q redirigió a %q", back, loc)
		}
	}
	w := e.post("/clients/"+itoa(cid)+"/state", url.Values{"state": {"enabled"}, "back": {"/clients/" + itoa(cid)}})
	if w.Header().Get("Location") != "/clients/"+itoa(cid) {
		t.Errorf("back interno debe respetarse: %q", w.Header().Get("Location"))
	}
}

func TestSyncFailureIsReported(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.srv.sync = func() error { return io.ErrClosedPipe }
	w := e.post("/clients/"+itoa(cid)+"/state", url.Values{"state": {"enabled"}})
	var flashCookie string
	for _, c := range w.Result().Cookies() {
		if c.Name == "flash" {
			flashCookie = c.Value
		}
	}
	if !strings.HasPrefix(flashCookie, "warn:") {
		t.Fatalf("un fallo de sincronización debe avisarse como advertencia, flash=%q", flashCookie)
	}
}

// Recorre todas las páginas con datos reales: un error de plantilla se
// registra en el log (la respuesta ya empezó) y haría fallar el test.
func TestAllPagesRender(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.client("aa:bb:cc:dd:ee:02", "192.168.128.2", "")
	tid, _ := e.st.CreateTemplate("web-dev", "para desarrollo web")
	e.st.AssignTemplate(cid, tid)
	e.st.AddRule(store.Owner{TemplateID: tid}, policy.Rule{Action: policy.Block, Kind: policy.KindDomain, Pattern: "github.com"}, time.Now())
	rid, _ := e.st.AddRule(store.Owner{ClientID: cid}, policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "**"}, time.Now())
	e.st.AddPublished(cid, "tcp", 2222, 22)
	e.st.SetState(cid, store.StateEnabled)
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: "github.com", DstIP: "4.4.4.4", Allowed: true, Level: policy.LevelClient, RuleID: rid})
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "conn", DstIP: "1.1.1.1", Proto: "tcp", Port: 443, Level: policy.LevelDefault})
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: "viejo.com", Allowed: true, Level: policy.LevelClient, RuleID: 9999})

	for _, p := range []string{
		"/clients", "/clients/" + itoa(cid), "/templates", "/templates/" + itoa(tid), "/ports",
		"/events", "/events?result=blocked&since=7d&q=google", "/events?client=" + itoa(cid), "/events/rows?result=all",
		"/clients/99", "/templates/99", "/login",
	} {
		w := e.do("GET", p, nil, nil)
		if w.Code != 200 && w.Code != 404 {
			t.Errorf("%s: %d", p, w.Code)
		}
		if !strings.Contains(w.Body.String(), "</") {
			t.Errorf("%s: respuesta sin HTML", p)
		}
	}
	for _, id := range []int64{1, 2, 3} {
		for _, suffix := range []string{"/rule"} {
			if w := e.do("GET", "/events/"+itoa(id)+suffix, nil, nil); w.Code != 200 {
				t.Errorf("panel %d: %d", id, w.Code)
			}
		}
	}
	if strings.Contains(e.logs.String(), "level=ERROR") {
		t.Fatalf("errores de renderizado:\n%s", e.logs)
	}
	// la página de clientes muestra el pendiente destacado y el nombre
	body := e.do("GET", "/clients", nil, nil).Body.String()
	if !strings.Contains(body, "pendiente") || !strings.Contains(body, "dev1") {
		t.Errorf("clientes:\n%s", body)
	}
	if !strings.Contains(e.do("GET", "/events", nil, nil).Body.String(), "regla eliminada") {
		t.Error("una regla borrada debe mostrarse como eliminada")
	}
}

func TestHTMLEscapesHostileNames(t *testing.T) {
	e := newEnv(t)
	e.login()
	// un cliente controla su hostname (DHCP) y el nombre DNS que consulta
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", `<script>alert(1)</script>`)
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "dns", Domain: `"><img src=x onerror=alert(1)>`, Level: policy.LevelDefault})
	for _, p := range []string{"/clients", "/clients/" + itoa(cid), "/events", "/events/rows"} {
		b := e.do("GET", p, nil, nil).Body.String()
		if strings.Contains(b, "<script>alert") || strings.Contains(b, "<img src=x") {
			t.Errorf("%s no escapa contenido hostil:\n%s", p, b)
		}
	}
}

func TestRepeatedEventsShowCounterAndPreviewWeighsAttempts(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.st.SetState(cid, store.StateEnabled)
	t0 := time.Now().Add(-time.Hour)
	// el mismo intento 40 veces, y otro distinto una sola vez
	for i := 0; i < 40; i++ {
		e.st.AddEvent(store.Event{TS: t0.Add(time.Duration(i) * time.Minute), ClientID: cid, SrcIP: "192.168.128.1", Source: "conn", DstIP: "8.8.8.8", Proto: "udp", Port: 53, Level: policy.LevelDefault})
	}
	e.st.AddEvent(store.Event{TS: time.Now(), ClientID: cid, SrcIP: "192.168.128.1", Source: "conn", DstIP: "1.1.1.1", Proto: "tcp", Port: 443, Level: policy.LevelDefault})

	body := e.do("GET", "/events/rows", nil, nil).Body.String()
	if strings.Count(body, "8.8.8.8:53") != 1 {
		t.Fatalf("el intento repetido debe ser una sola fila:\n%s", body)
	}
	if !strings.Contains(body, "×40") {
		t.Errorf("debe mostrar el contador ×40:\n%s", body)
	}
	if strings.Contains(body, "×1<") {
		t.Error("una sola vez no lleva contador")
	}

	evs, _ := e.st.ListEvents(store.EventFilter{Text: "8.8.8.8"})
	panel := e.do("GET", "/events/"+itoa(evs[0].ID)+"/rule", nil, nil).Body.String()
	if !strings.Contains(panel, "40 veces") {
		t.Errorf("el panel debe decir cuántas veces ocurrió:\n%s", panel)
	}
	// la vista previa cuenta intentos: permitir 8.8.8.8 cambia 40 de 41 intentos, no "1 de 2 filas"
	w := e.post("/events/"+itoa(evs[0].ID)+"/preview", url.Values{"owner": {"c"}, "action": {"allow"}, "pattern": {"8.8.8.8"}, "proto": {"udp"}, "port": {"53"}})
	if !strings.Contains(w.Body.String(), "cambiaría el resultado de 40 de los 41 intentos") {
		t.Fatalf("la vista previa debe pesar los intentos:\n%s", w.Body)
	}
}
