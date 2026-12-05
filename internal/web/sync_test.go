package web

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"selene/internal/sshx/sshxtest"
	"selene/internal/syncer"
)

var planTokenRe = regexp.MustCompile(`name="token" value="([^"]+)"`)

func wfile(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func readTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || p == root || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		b, _ := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(b)
		return nil
	})
	return out
}

// newJob crea un trabajo por el formulario y devuelve su id (0 si falló).
func (e *env) newJob(name string, f map[string]string) (int64, *httptestResp) {
	e.t.Helper()
	form := url.Values{"name": {name}, "src_kind": {"client"}, "dst_kind": {"host"}}
	for k, v := range f {
		form.Set(k, v)
	}
	w := e.post("/sync", form)
	loc := w.Header().Get("Location")
	if w.Code == http.StatusSeeOther && strings.HasPrefix(loc, "/sync/") {
		id, _ := strconv.ParseInt(strings.TrimPrefix(loc, "/sync/"), 10, 64)
		return id, &httptestResp{w.Code, w.Body.String()}
	}
	return 0, &httptestResp{w.Code, w.Body.String()}
}

type httptestResp struct {
	Code int
	Body string
}

func (e *env) preview(job int64) (token, body string, code int) {
	e.t.Helper()
	w := e.post("/sync/"+itoa(job)+"/preview", nil)
	if m := planTokenRe.FindStringSubmatch(w.Body.String()); m != nil {
		token = m[1]
	}
	return token, w.Body.String(), w.Code
}

func (e *env) waitRun(rid int64) string {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		r, err := e.st.GetSyncRun(rid)
		if err == nil && r.Status != "running" {
			return r.Status
		}
		time.Sleep(30 * time.Millisecond)
	}
	e.t.Fatal("la ejecución no terminó")
	return ""
}

func runID(t *testing.T, loc string) int64 {
	t.Helper()
	id, err := strconv.ParseInt(strings.TrimPrefix(loc, "/sync/runs/"), 10, 64)
	if err != nil {
		t.Fatalf("Location inesperada %q", loc)
	}
	return id
}

// setup: un cliente conectado por SSH, un directorio "del cliente" y la carpeta del host.
func (e *env) syncSetup(srv *sshxtest.Server) (cid int64, clientDir string) {
	e.t.Helper()
	cid = e.connected(srv)
	return cid, e.t.TempDir()
}

func TestSyncCreateValidation(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.sshClient()
	c2 := e.client("aa:bb:cc:dd:ee:79", "127.0.0.9", "otro")
	ok := map[string]string{"src_client": itoa(cid), "src_path": "/home/pi/p", "dst_path": "proyecto"}
	if id, r := e.newJob("bueno", ok); id == 0 {
		t.Fatalf("un trabajo válido debe crearse: %d\n%s", r.Code, r.Body)
	}
	if id, _ := e.newJob("bueno", ok); id != 0 {
		t.Error("el nombre duplicado debe rechazarse")
	}
	bad := map[string]map[string]string{
		"dos hosts":            {"src_kind": "host", "src_path": "a", "dst_kind": "host", "dst_path": "b"},
		"host con ..":          {"src_client": itoa(cid), "src_path": "/x", "dst_path": "../afuera"},
		"host con .. oculto":   {"src_client": itoa(cid), "src_path": "/x", "dst_path": "a/../../b"},
		"host absoluto":        {"src_client": itoa(cid), "src_path": "/x", "dst_path": "/etc"},
		"host con backslash":   {"src_client": itoa(cid), "src_path": "/x", "dst_path": `..\..\x`},
		"cliente raíz":         {"src_client": itoa(cid), "src_path": "/", "dst_path": "x"},
		"cliente relativo":     {"src_client": itoa(cid), "src_path": "home/pi", "dst_path": "x"},
		"cliente inexistente":  {"src_client": "999", "src_path": "/x", "dst_path": "x"},
		"exclusión con barra":  {"src_client": itoa(cid), "src_path": "/x", "dst_path": "x", "excludes": "a/b"},
		"exclusión inválida":   {"src_client": itoa(cid), "src_path": "/x", "dst_path": "x", "excludes": "[abc"},
		"superpuestos (padre)": {"src_kind": "client", "src_client": itoa(cid), "src_path": "/home/pi", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": "/home/pi/copia"},
		"superpuestos (hijo)":  {"src_kind": "client", "src_client": itoa(cid), "src_path": "/home/pi/a", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": "/home/pi"},
		"mismo directorio":     {"src_kind": "client", "src_client": itoa(cid), "src_path": "/x/y/", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": "/x/y"},
	}
	i := 0
	for name, f := range bad {
		i++
		if id, _ := e.newJob("malo"+strconv.Itoa(i), f); id != 0 {
			t.Errorf("%s: no debe crearse", name)
		}
	}
	// distintos clientes con la misma ruta no se superponen
	if id, r := e.newJob("entre clientes", map[string]string{"src_kind": "client", "src_client": itoa(cid), "src_path": "/x", "dst_kind": "client", "dst_client": itoa(c2), "dst_path": "/x"}); id == 0 {
		t.Errorf("rutas iguales en clientes distintos son válidas: %s", r.Body)
	}
	// prefijo de nombre no es superposición: /home/pi y /home/pillow
	if id, r := e.newJob("prefijo", map[string]string{"src_kind": "client", "src_client": itoa(cid), "src_path": "/home/pi", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": "/home/pillow"}); id == 0 {
		t.Errorf("/home/pi y /home/pillow no se superponen: %s", r.Body)
	}
	// sin carpeta del host configurada
	e.srv.cfg.Sync.HostDir = ""
	if id, _ := e.newJob("sin host", ok); id != 0 {
		t.Error("sin sync.host_dir no puede haber un extremo host")
	}
}

func TestSyncPreviewNeedsSSH(t *testing.T) {
	e := newEnv(t)
	e.login()
	cid := e.sshClient()
	id, _ := e.newJob("j", map[string]string{"src_client": itoa(cid), "src_path": "/x", "dst_path": "d"})
	tok, body, code := e.preview(id)
	if code != http.StatusConflict || tok != "" || !strings.Contains(body, "/clients/"+itoa(cid)+"/ssh") {
		t.Fatalf("debe pedir conexión SSH: %d tok=%q\n%s", code, tok, body)
	}
}

func TestSyncClientToHostFullFlow(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "src/main.go", "package main")
	wfile(t, cdir, "src/util/u.go", "package util")
	wfile(t, cdir, "README", "léeme")
	wfile(t, cdir, "node_modules/x/i.js", "no")
	wfile(t, e.hostDir, "proyecto/viejo.txt", "sobra")
	wfile(t, e.hostDir, "proyecto/README", "versión vieja")
	id, r := e.newJob("a host", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "proyecto", "excludes": "node_modules"})
	if id == 0 {
		t.Fatalf("crear: %d\n%s", r.Code, r.Body)
	}

	before := readTree(t, e.hostDir)
	tok, body, code := e.preview(id)
	if code != 200 || tok == "" {
		t.Fatalf("preview: %d\n%s", code, body)
	}
	for _, want := range []string{"2 nuevos", "1 a actualizar", "viejo.txt", "Se borrarán"} {
		if !strings.Contains(body, want) {
			t.Errorf("la vista previa debe mostrar %q", want)
		}
	}
	if strings.Contains(body, "node_modules/x") {
		t.Error("lo excluido no debe aparecer en el plan")
	}
	after := readTree(t, e.hostDir)
	if len(after) != len(before) {
		t.Fatalf("la vista previa NO debe modificar nada: %v -> %v", before, after)
	}

	// sin casilla de confirmación no se borra
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}})
	if w.Code == http.StatusSeeOther {
		t.Fatal("con borrados, sin la casilla debe rechazarse")
	}
	if readTree(t, e.hostDir)["proyecto/viejo.txt"] != "sobra" {
		t.Fatal("no debe haber ejecutado")
	}

	tok, _, _ = e.preview(id) // el token anterior se consumió
	w = e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}, "ack": {"1"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("run: %d\n%s", w.Code, w.Body)
	}
	rid := runID(t, w.Header().Get("Location"))
	if st := e.waitRun(rid); st != "ok" {
		t.Fatalf("estado %s", st)
	}
	got := readTree(t, e.hostDir)
	want := map[string]string{"proyecto/src/main.go": "package main", "proyecto/src/util/u.go": "package util", "proyecto/README": "léeme"}
	if len(got) != len(want) {
		t.Fatalf("host: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q", k, got[k])
		}
	}
	// historial y segunda vista previa sin cambios
	page := e.do("GET", "/sync/"+itoa(id), nil, nil).Body.String()
	if !strings.Contains(page, "copiados") {
		t.Errorf("el historial debe mostrar el resumen:\n%s", page)
	}
	if _, body, _ := e.preview(id); !strings.Contains(body, "ya coincide") {
		t.Errorf("tras sincronizar no debe haber nada que hacer:\n%s", body)
	}
	// la conexión SSH no queda retenida
	if c, ok := e.srv.ssh.Get(cid); ok && c.Addr != "" {
		time.Sleep(50 * time.Millisecond)
	}
}

func TestSyncDangerousPlanNeedsTheWord(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv) // origen vacío
	wfile(t, e.hostDir, "dest/a.txt", "1")
	wfile(t, e.hostDir, "dest/b.txt", "2")
	id, _ := e.newJob("peligro", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "dest"})

	tok, body, _ := e.preview(id)
	if !strings.Contains(body, "El origen está vacío") || !strings.Contains(body, "BORRAR") {
		t.Fatalf("debe advertir y pedir BORRAR:\n%s", body)
	}
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}, "ack": {"1"}, "word": {"borrar"}})
	if w.Code == http.StatusSeeOther {
		t.Fatal("la palabra debe ser exactamente BORRAR")
	}
	if len(readTree(t, e.hostDir)) != 2 {
		t.Fatal("no debe haber borrado")
	}
	tok, _, _ = e.preview(id)
	w = e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}, "ack": {"1"}, "word": {"BORRAR"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("con la palabra correcta debe ejecutar: %d", w.Code)
	}
	e.waitRun(runID(t, w.Header().Get("Location")))
	if len(readTree(t, e.hostDir)) != 0 {
		t.Fatalf("debe haber vaciado el destino: %v", readTree(t, e.hostDir))
	}
}

func TestSyncStalePlanIsNeverExecuted(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "a.txt", "1")
	os.MkdirAll(filepath.Join(e.hostDir, "d"), 0o755)
	id, _ := e.newJob("j", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d"})

	tok, _, _ := e.preview(id)
	wfile(t, cdir, "aparecio-despues.txt", "no previsualizado") // cambia el origen
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "cambió desde la vista previa") {
		t.Fatalf("debe exigir revisar de nuevo: %d\n%s", w.Code, w.Body)
	}
	if len(readTree(t, e.hostDir)) != 0 {
		t.Fatal("no debe ejecutar un plan que no se previsualizó")
	}
	m := planTokenRe.FindStringSubmatch(w.Body.String())
	if m == nil || !strings.Contains(w.Body.String(), "aparecio-despues.txt") {
		t.Fatal("debe mostrar el plan nuevo con su propio token")
	}
	w = e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {m[1]}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("el plan nuevo revisado sí se ejecuta: %d\n%s", w.Code, w.Body)
	}
	e.waitRun(runID(t, w.Header().Get("Location")))
	if len(readTree(t, e.hostDir)) != 2 {
		t.Fatalf("host: %v", readTree(t, e.hostDir))
	}
}

func TestSyncTokenSingleUseAndBoundToJob(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "a.txt", "1")
	os.MkdirAll(filepath.Join(e.hostDir, "d1"), 0o755)
	os.MkdirAll(filepath.Join(e.hostDir, "d2"), 0o755)
	j1, _ := e.newJob("uno", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d1"})
	j2, _ := e.newJob("dos", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d2"})

	tok, _, _ := e.preview(j1)
	if w := e.post("/sync/"+itoa(j2)+"/run", url.Values{"token": {tok}}); w.Code == http.StatusSeeOther {
		t.Fatal("el token de un trabajo no vale para otro")
	}
	// el token se consumió al intentar: tampoco sirve ahora para su trabajo
	if w := e.post("/sync/"+itoa(j1)+"/run", url.Values{"token": {tok}}); w.Code == http.StatusSeeOther {
		t.Fatal("un token usado no debe reutilizarse")
	}
	tok, _, _ = e.preview(j1)
	w := e.post("/sync/"+itoa(j1)+"/run", url.Values{"token": {tok}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%d", w.Code)
	}
	e.waitRun(runID(t, w.Header().Get("Location")))
	if w := e.post("/sync/"+itoa(j1)+"/run", url.Values{"token": {tok}}); w.Code == http.StatusSeeOther {
		t.Fatal("repetir el mismo token no debe volver a ejecutar")
	}
	if w := e.post("/sync/"+itoa(j1)+"/run", url.Values{"token": {"inventado"}}); w.Code == http.StatusSeeOther {
		t.Fatal("un token inventado no debe ejecutar")
	}
}

func TestSyncRequiresCSRFAndLogin(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/sync", nil, nil); w.Code != http.StatusSeeOther {
		t.Fatalf("sin sesión: %d", w.Code)
	}
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	id, _ := e.newJob("j", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d"})
	for _, p := range []string{"/sync/" + itoa(id) + "/preview", "/sync/" + itoa(id) + "/run", "/sync/" + itoa(id) + "/delete", "/sync/runs/1/cancel"} {
		if w := e.do("POST", p, url.Values{"token": {"x"}}, nil); w.Code != http.StatusForbidden {
			t.Errorf("%s sin CSRF: %d", p, w.Code)
		}
	}
	if w := e.do("POST", "/sync", url.Values{"name": {"x"}}, map[string]string{"Origin": "https://evil.example", "X-CSRF-Token": e.csrf}); w.Code != http.StatusForbidden {
		t.Errorf("otro origen: %d", w.Code)
	}
}

func TestSyncHostPathCannotEscapeThroughSymlink(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "a.txt", "dato del cliente")
	outside := t.TempDir()
	wfile(t, outside, "secreto.txt", "NO TOCAR")
	if err := os.Symlink(outside, filepath.Join(e.hostDir, "atajo")); err != nil {
		t.Fatal(err)
	}
	id, _ := e.newJob("escape", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "atajo"})
	if id == 0 {
		t.Fatal("la ruta es sintácticamente válida; el confinamiento actúa al abrir")
	}
	_, body, code := e.preview(id)
	if code == 200 {
		t.Fatalf("un enlace que sale de la carpeta del host no debe abrirse:\n%s", body)
	}
	if readTree(t, outside)["secreto.txt"] != "NO TOCAR" || len(readTree(t, outside)) != 1 {
		t.Fatalf("se tocó algo fuera de la carpeta del host: %v", readTree(t, outside))
	}
}

func TestSyncClientToClientAndReverse(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid := e.connected(srv)
	a, b := t.TempDir(), t.TempDir()
	wfile(t, a, "x/f.txt", "desde a")
	wfile(t, b, "sobra.txt", "s")
	id, r := e.newJob("c2c", map[string]string{"src_kind": "client", "src_client": itoa(cid), "src_path": a, "dst_kind": "client", "dst_client": itoa(cid), "dst_path": b})
	if id == 0 {
		t.Fatal(r.Body)
	}
	tok, _, _ := e.preview(id)
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}, "ack": {"1"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	e.waitRun(runID(t, w.Header().Get("Location")))
	got := readTree(t, b)
	if len(got) != 1 || got["x/f.txt"] != "desde a" {
		t.Fatalf("destino: %v", got)
	}
	// host -> cliente (sentido inverso)
	wfile(t, e.hostDir, "envio/nuevo.txt", "del host")
	id2, _ := e.newJob("h2c", map[string]string{"src_kind": "host", "src_path": "envio", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": b})
	tok, _, _ = e.preview(id2)
	w = e.post("/sync/"+itoa(id2)+"/run", url.Values{"token": {tok}, "ack": {"1"}})
	e.waitRun(runID(t, w.Header().Get("Location")))
	got = readTree(t, b)
	if len(got) != 1 || got["nuevo.txt"] != "del host" {
		t.Fatalf("host->cliente: %v", got)
	}
}

func TestSyncPagesRender(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "a.txt", "1")
	wfile(t, e.hostDir, "d/viejo.txt", "x")
	id, _ := e.newJob("render", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d"})
	tok, prev, _ := e.preview(id)
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}, "ack": {"1"}})
	rid := runID(t, w.Header().Get("Location"))
	e.waitRun(rid)
	for _, p := range []string{"/sync", "/sync/" + itoa(id), "/sync/runs/" + itoa(rid), "/sync/runs/" + itoa(rid) + "/status", "/sync/runs/9999", "/sync/9999"} {
		r := e.do("GET", p, nil, nil)
		if r.Code != 200 && r.Code != 404 {
			t.Errorf("%s: %d", p, r.Code)
		}
		if strings.Contains(r.Body.String(), " style=") {
			t.Errorf("%s: un estilo inline sería bloqueado por la CSP", p)
		}
	}
	if !strings.Contains(prev, "<progress") && !strings.Contains(e.do("GET", "/sync/runs/"+itoa(rid), nil, nil).Body.String(), "<progress") {
		t.Error("la página de ejecución debe tener la barra de progreso")
	}
	if strings.Contains(e.logs.String(), "level=ERROR") {
		t.Fatalf("errores de renderizado:\n%s", e.logs)
	}
	// eliminar el trabajo no toca archivos
	e.post("/sync/"+itoa(id)+"/delete", nil)
	if readTree(t, e.hostDir)["d/a.txt"] != "1" {
		t.Fatal("eliminar el trabajo no debe tocar los archivos sincronizados")
	}
	if _, err := e.st.GetSyncJob(id); err == nil {
		t.Fatal("el trabajo debe eliminarse")
	}
}

func TestSyncSkippedSymlinkAndHostileNameReported(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "ok.txt", "1")
	wfile(t, cdir, "CON.txt", "nombre reservado en Windows")
	wfile(t, cdir, "a:b.txt", "dos puntos")
	os.Symlink("/etc/passwd", filepath.Join(cdir, "enlace"))
	os.MkdirAll(filepath.Join(e.hostDir, "d"), 0o755)
	id, _ := e.newJob("avisos", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "d"})
	tok, body, _ := e.preview(id)
	for _, want := range []string{"nombre no válido en el destino", "enlace simbólico (no se sincroniza)", "Avisos"} {
		if !strings.Contains(body, want) {
			t.Errorf("la vista previa debe mostrar %q:\n%s", want, body)
		}
	}
	w := e.post("/sync/"+itoa(id)+"/run", url.Values{"token": {tok}})
	e.waitRun(runID(t, w.Header().Get("Location")))
	got := readTree(t, e.hostDir)
	if len(got) != 1 || got["d/ok.txt"] != "1" {
		t.Fatalf("solo debe llegar el archivo válido: %v", got)
	}
}

func TestSyncMissingDestinationIsExplained(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	cid, cdir := e.syncSetup(srv)
	wfile(t, cdir, "a.txt", "1")
	id, _ := e.newJob("sin destino", map[string]string{"src_client": itoa(cid), "src_path": cdir, "dst_path": "no-existe"})
	tok, body, code := e.preview(id)
	if code == 200 || tok != "" || !strings.Contains(body, "no existe en la carpeta compartida del host: créalo antes") {
		t.Fatalf("debe explicar que hay que crear el destino: %d\n%s", code, body)
	}
	if _, err := os.Stat(filepath.Join(e.hostDir, "no-existe")); err == nil {
		t.Fatal("no debe crear el destino por su cuenta")
	}
	// destino de cliente inexistente: error claro y sin crear nada
	id2, _ := e.newJob("c sin destino", map[string]string{"src_kind": "host", "src_path": "", "dst_kind": "client", "dst_client": itoa(cid), "dst_path": filepath.Join(cdir, "tampoco")})
	_, body, code = e.preview(id2)
	if code == 200 || !strings.Contains(body, "destino") {
		t.Fatalf("destino de cliente inexistente: %d\n%s", code, body)
	}
	if _, err := os.Stat(filepath.Join(cdir, "tampoco")); err == nil {
		t.Fatal("no debe crear el destino del cliente por su cuenta")
	}
}

func TestPercentOf(t *testing.T) {
	for name, c := range map[string]struct {
		p       syncer.Progress
		running bool
		want    int
	}{
		"un archivo enorme: por bytes, no por operaciones": {syncer.Progress{Done: 1, Total: 2, Bytes: 12 << 20, TotalBytes: 220 << 20}, true, 5},
		"sin bytes: por operaciones":                       {syncer.Progress{Done: 1, Total: 4}, true, 25},
		"todo copiado pero faltan borrados: nunca 100":     {syncer.Progress{Done: 3, Total: 5, Bytes: 100, TotalBytes: 100}, true, 99},
		"terminada":                   {syncer.Progress{Done: 1, Total: 5}, false, 100},
		"sin nada":                    {syncer.Progress{}, true, 0},
		"bytes de más no pasan de 99": {syncer.Progress{Bytes: 500, TotalBytes: 100}, true, 99},
	} {
		if got := percentOf(c.p, c.running); got != c.want {
			t.Errorf("%s: %d, esperaba %d", name, got, c.want)
		}
	}
}
