package web

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"selene/internal/config"
	"selene/internal/store"
)

func newNoAuth(t *testing.T, hosts ...string) *env {
	t.Helper()
	e := newEnvWith(t, func(c *config.Config) {
		c.Web.Auth = false
		c.Web.AllowedHosts = hosts
	})
	e.host = "10.90.0.16:8443" // el navegador entra por IP
	return e
}

// session simula la primera visita de un navegador: recibe cookie y token.
func (e *env) session() {
	e.t.Helper()
	w := e.do("GET", "/clients", nil, nil)
	if w.Code != 200 {
		e.t.Fatalf("GET /clients sin login: %d\n%s", w.Code, w.Body)
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			e.cookie = c
		}
	}
	if e.cookie == nil {
		e.t.Fatal("debe entregar una cookie de sesión automática")
	}
	m := regexp.MustCompile(`X-CSRF-Token":"([^"]+)"`).FindStringSubmatch(w.Body.String())
	if m == nil {
		e.t.Fatal("la página debe llevar el token CSRF")
	}
	e.csrf = m[1]
}

func TestNoAuthNeedsNoLoginButShowsWarning(t *testing.T) {
	e := newNoAuth(t)
	w := e.do("GET", "/clients", nil, nil)
	if w.Code != 200 {
		t.Fatalf("sin login debe abrir directo: %d", w.Code)
	}
	b := w.Body.String()
	if !strings.Contains(b, "Autenticación desactivada") {
		t.Error("debe mostrar un aviso permanente")
	}
	if strings.Contains(b, `action="/logout"`) {
		t.Error("sin login no hay 'Salir'")
	}
	for _, p := range []string{"/events", "/templates", "/ports", "/sync"} {
		if r := e.do("GET", p, nil, nil); r.Code != 200 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
	// /login ya no tiene sentido
	if r := e.do("GET", "/login", nil, nil); r.Code != http.StatusSeeOther || r.Header().Get("Location") != "/clients" {
		t.Errorf("/login debe redirigir: %d %s", r.Code, r.Header().Get("Location"))
	}
	if r := e.do("POST", "/login", url.Values{"password": {"x"}}, nil); r.Code != http.StatusSeeOther {
		t.Errorf("POST /login: %d", r.Code)
	}
	// con el login activado el aviso no aparece (comportamiento normal intacto)
	n := newEnv(t)
	n.login()
	if strings.Contains(n.do("GET", "/clients", nil, nil).Body.String(), "Autenticación desactivada") {
		t.Error("con auth activada no debe haber aviso")
	}
}

func TestNoAuthStillEnforcesCSRFAndOrigin(t *testing.T) {
	e := newNoAuth(t)
	id := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	path := "/clients/" + itoa(id) + "/state"
	form := url.Values{"state": {"enabled"}}

	// un POST "a ciegas" (sin haber recibido nunca la cookie) no pasa
	if w := e.do("POST", path, form, nil); w.Code != http.StatusForbidden {
		t.Errorf("sin cookie ni token: %d", w.Code)
	}
	e.session()
	if w := e.do("POST", path, form, nil); w.Code != http.StatusForbidden {
		t.Errorf("con cookie pero sin token: %d", w.Code)
	}
	bad := url.Values{"state": {"enabled"}, "csrf": {"falso"}}
	if w := e.do("POST", path, bad, nil); w.Code != http.StatusForbidden {
		t.Errorf("token falso: %d", w.Code)
	}
	good := url.Values{"state": {"enabled"}, "csrf": {e.csrf}}
	if w := e.do("POST", path, good, map[string]string{"Origin": "https://evil.example"}); w.Code != http.StatusForbidden {
		t.Errorf("otro origen: %d", w.Code)
	}
	if w := e.do("POST", path, good, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
		t.Errorf("cross-site: %d", w.Code)
	}
	if c, _ := e.st.GetClient(id); c.State != store.StatePending {
		t.Fatalf("nada rechazado debe cambiar el estado: %v", c.State)
	}
	if w := e.do("POST", path, good, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("con cookie y token: %d", w.Code)
	}
	if c, _ := e.st.GetClient(id); c.State != store.StateEnabled {
		t.Fatal("debe habilitarse")
	}
}

func TestNoAuthBlocksDNSRebinding(t *testing.T) {
	e := newNoAuth(t, "macgtw.lab")
	e.session()
	id := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")

	// Una página maliciosa resuelve su dominio a la IP de Macgtw: el navegador
	// la ve "del mismo origen", con cookie y token válidos, pero el Host es el suyo.
	for _, h := range []string{"evil.example.com", "evil.example.com:8443", "attacker.net", "10.90.0.16.evil.com", "macgtw.lab.evil.com", ""} {
		e.host = h
		if w := e.do("GET", "/clients", nil, nil); w.Code != http.StatusForbidden {
			t.Errorf("Host %q debe rechazarse (rebinding): %d", h, w.Code)
		}
		if w := e.do("POST", "/clients/"+itoa(id)+"/state", url.Values{"state": {"enabled"}, "csrf": {e.csrf}}, nil); w.Code != http.StatusForbidden {
			t.Errorf("POST con Host %q debe rechazarse: %d", h, w.Code)
		}
		if w := e.do("GET", "/events/rows", nil, nil); w.Code != http.StatusForbidden {
			t.Errorf("Host %q en /events/rows: %d", h, w.Code)
		}
	}
	if c, _ := e.st.GetClient(id); c.State == store.StateEnabled {
		t.Fatal("un ataque por rebinding no debe poder habilitar clientes")
	}
	for _, h := range []string{"10.90.0.16", "10.90.0.16:8443", "192.168.56.1:8443", "[::1]:8443", "127.0.0.1", "localhost:8443", "LOCALHOST", "macgtw.lab", "MacGtw.Lab:8443"} {
		e.host = h
		if w := e.do("GET", "/clients", nil, nil); w.Code != 200 {
			t.Errorf("Host %q debe aceptarse: %d", h, w.Code)
		}
	}
}

func TestAuthEnabledDoesNotRestrictHost(t *testing.T) {
	// El comportamiento normal no cambia: con contraseña se puede entrar por nombre.
	e := newEnv(t)
	e.host = "selene.midominio.lan"
	e.login()
	if w := e.do("GET", "/clients", nil, nil); w.Code != 200 {
		t.Fatalf("con auth activada el Host no se restringe: %d", w.Code)
	}
}

func TestNoAuthTamperedCookieIsReplacedNotTrusted(t *testing.T) {
	e := newNoAuth(t)
	id := e.client("aa:bb:cc:dd:ee:01", "192.168.128.1", "dev1")
	e.session()
	oldCSRF := e.csrf
	e.cookie.Value = e.cookie.Value[:len(e.cookie.Value)-3] + "xxx"
	w := e.do("GET", "/clients", nil, nil)
	if w.Code != 200 {
		t.Fatalf("una cookie alterada se descarta y se emite otra: %d", w.Code)
	}
	var fresh string
	for _, c := range w.Result().Cookies() {
		if c.Name == sessionCookie {
			fresh = c.Value
		}
	}
	if fresh == "" || fresh == e.cookie.Value {
		t.Fatal("debe emitir una cookie nueva")
	}
	// el token viejo no sirve con la cookie nueva
	e.cookie.Value = fresh
	if w := e.do("POST", "/clients/"+itoa(id)+"/state", url.Values{"state": {"enabled"}, "csrf": {oldCSRF}}, nil); w.Code != http.StatusForbidden {
		t.Fatalf("el token de otra sesión no debe valer: %d", w.Code)
	}
}

func TestNoAuthWorksForAllMutatingAreas(t *testing.T) {
	// Un recorrido por las áreas sensibles: todas siguen exigiendo cookie+token.
	e := newNoAuth(t)
	e.session()
	cid := e.sshClient()
	for _, p := range []string{
		"/clients/" + itoa(cid) + "/state", "/clients/" + itoa(cid) + "/rules", "/rules/1/delete", "/templates", "/ports",
		"/clients/" + itoa(cid) + "/ssh/connect", "/clients/" + itoa(cid) + "/files/delete", "/clients/" + itoa(cid) + "/files/mkdir",
		"/sync", "/sync/1/run", "/sync/1/delete", "/events/1/rule",
	} {
		if w := e.do("POST", p, url.Values{"x": {"y"}}, nil); w.Code != http.StatusForbidden {
			t.Errorf("POST %s sin token: %d", p, w.Code)
		}
	}
}
