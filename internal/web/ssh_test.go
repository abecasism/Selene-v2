package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"

	"selene/internal/sshx/sshxtest"
	"selene/internal/store"
)

var tokenRe = regexp.MustCompile(`name="token" value="([^"]+)"`)

// sshClient registra un cliente en 127.0.0.1 (el servidor SSH de prueba) y
// devuelve su id. La IP del cliente es el destino de la conexión.
func (e *env) sshClient() int64 {
	e.t.Helper()
	return e.client("aa:bb:cc:dd:ee:77", "127.0.0.1", "sshbox")
}

// connect hace el flujo completo: conectar, confirmar la huella si se pide.
func (e *env) connect(id int64, srv *sshxtest.Server, user, pw string) *httptest.ResponseRecorder {
	e.t.Helper()
	form := url.Values{"user": {user}, "port": {itoa(int64(srv.Port))}, "password": {pw}}
	w := e.post("/clients/"+itoa(id)+"/ssh/connect", form)
	if m := tokenRe.FindStringSubmatch(w.Body.String()); m != nil {
		w = e.post("/clients/"+itoa(id)+"/ssh/connect", url.Values{"token": {m[1]}})
	}
	return w
}

func TestSSHConnectTOFUFlow(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.sshClient()
	srv := sshxtest.New(t, "s3cret")
	path := "/clients/" + itoa(id) + "/ssh/connect"

	// 1) primera vez, con el usuario "root" (el filtro de caracteres no debe rechazarlo)
	w := e.post(path, url.Values{"user": {"root"}, "port": {itoa(int64(srv.Port))}, "password": {"s3cret"}})
	body := html.UnescapeString(w.Body.String())
	fp := ssh.FingerprintSHA256(srv.HostKey.PublicKey())
	if !strings.Contains(body, "ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub") {
		t.Errorf("la instrucción debe nombrar el archivo del tipo de clave mostrado:\n%s", body)
	}
	if strings.Contains(body, "{"+tokenRe.FindStringSubmatch(body)[1]) {
		t.Fatal("el menú no debe mostrar la estructura de confirmación (choque de nombres con base.Pending)")
	}
	if w.Code != 200 || !strings.Contains(body, fp) || !strings.Contains(body, "La huella coincide") {
		t.Fatalf("debe pedir confirmar la huella %s: %d\n%s", fp, w.Code, body)
	}
	if strings.Contains(body, "s3cret") {
		t.Fatal("la contraseña no debe reaparecer en el HTML")
	}
	if _, ok := e.srv.ssh.Get(id); ok {
		t.Fatal("no debe conectar sin confirmar la huella")
	}
	if h, _ := e.st.HostKey(id); h != "" {
		t.Fatal("no debe fijar la clave sin confirmar")
	}
	tok := tokenRe.FindStringSubmatch(body)[1]

	// 2) confirmar
	w = e.post(path, url.Values{"token": {tok}})
	if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/terminal") {
		t.Fatalf("confirmar: %d %s\n%s", w.Code, w.Header().Get("Location"), w.Body)
	}
	if _, ok := e.srv.ssh.Get(id); !ok {
		t.Fatal("debe quedar conectado")
	}
	if s, _ := e.st.SSHSettings(id); s.User != "root" || s.Port != srv.Port || s.HostKey == "" {
		t.Fatalf("debe recordar usuario, puerto y clave: %+v", s)
	}

	// 3) el token es de un solo uso
	w = e.post(path, url.Values{"token": {tok}})
	if !strings.Contains(w.Body.String(), "venció") {
		t.Fatalf("token reutilizado debe rechazarse:\n%s", w.Body)
	}

	// 4) con la clave ya fijada reconecta sin pedir nada
	e.post("/clients/"+itoa(id)+"/ssh/disconnect", nil)
	if _, ok := e.srv.ssh.Get(id); ok {
		t.Fatal("desconectar debe cerrar")
	}
	w = e.post(path, url.Values{"user": {"root"}, "port": {itoa(int64(srv.Port))}, "password": {"s3cret"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("reconexión: %d\n%s", w.Code, w.Body)
	}
}

func TestSSHTokenBoundToClient(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.sshClient()
	other := e.client("aa:bb:cc:dd:ee:78", "127.0.0.2", "otro")
	srv := sshxtest.New(t, "pw")
	w := e.post("/clients/"+itoa(id)+"/ssh/connect", url.Values{"user": {"u"}, "port": {itoa(int64(srv.Port))}, "password": {"pw"}})
	tok := tokenRe.FindStringSubmatch(w.Body.String())[1]
	// el token de un cliente no sirve para otro
	w = e.post("/clients/"+itoa(other)+"/ssh/connect", url.Values{"token": {tok}})
	if !strings.Contains(w.Body.String(), "venció") {
		t.Fatalf("el token no debe valer para otro cliente:\n%s", w.Body)
	}
	if _, ok := e.srv.ssh.Get(other); ok {
		t.Fatal("no debe conectar")
	}
}

func TestSSHHostKeyChangedAndForget(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.sshClient()
	srv := sshxtest.New(t, "pw")
	if w := e.connect(id, srv, "u", "pw"); w.Code != http.StatusSeeOther {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	e.post("/clients/"+itoa(id)+"/ssh/disconnect", nil)

	_, k, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := ssh.NewSignerFromKey(k)
	impostor := sshxtest.NewWithHostKey(t, "pw", other)
	w := e.post("/clients/"+itoa(id)+"/ssh/connect", url.Values{"user": {"u"}, "port": {itoa(int64(impostor.Port))}, "password": {"pw"}})
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), "La clave del host cambió") {
		t.Fatalf("debe advertir el cambio: %d\n%s", w.Code, w.Body)
	}
	if tokenRe.MatchString(w.Body.String()) {
		t.Fatal("un cambio de clave no debe ofrecer 'confiar y conectar'")
	}
	if _, ok := e.srv.ssh.Get(id); ok {
		t.Fatal("no debe conectar")
	}

	// olvidar es una acción explícita y separada; después vuelve a pedir confirmar
	e.post("/clients/"+itoa(id)+"/ssh/forget", nil)
	if h, _ := e.st.HostKey(id); h != "" {
		t.Fatal("debe olvidar la clave")
	}
	w = e.post("/clients/"+itoa(id)+"/ssh/connect", url.Values{"user": {"u"}, "port": {itoa(int64(impostor.Port))}, "password": {"pw"}})
	if !strings.Contains(html.UnescapeString(w.Body.String()), ssh.FingerprintSHA256(other.PublicKey())) {
		t.Fatalf("debe pedir confirmar la nueva huella:\n%s", w.Body)
	}
}

func TestSSHAuthRejectedAndValidation(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.sshClient()
	srv := sshxtest.New(t, "buena")
	w := e.connect(id, srv, "u", "mala")
	if !strings.Contains(w.Body.String(), "rechazó la autenticación") {
		t.Fatalf("%d\n%s", w.Code, w.Body)
	}
	path := "/clients/" + itoa(id) + "/ssh/connect"
	for name, f := range map[string]url.Values{
		"sin usuario":         {"user": {""}, "port": {"22"}},
		"usuario con espacio": {"user": {"a b"}, "port": {"22"}},
		"puerto inválido":     {"user": {"u"}, "port": {"99999"}},
		"puerto texto":        {"user": {"u"}, "port": {"abc"}},
	} {
		w := e.post(path, f)
		if !strings.Contains(w.Body.String(), `flash err`) {
			t.Errorf("%s: debe mostrar error:\n%s", name, w.Body)
		}
	}
	// el destino es siempre la IP del cliente: un campo "host" del formulario se ignora
	// (la huella ya quedó fijada al confirmarla antes, aunque la contraseña fallara)
	w = e.post(path, url.Values{"user": {"u"}, "port": {itoa(int64(srv.Port))}, "password": {"buena"}, "host": {"10.9.9.9"}})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("debió conectar a 127.0.0.1 ignorando 'host': %d\n%s", w.Code, w.Body)
	}
	if c, ok := e.srv.ssh.Get(id); !ok || !strings.HasPrefix(c.Addr, "127.0.0.1:") {
		t.Fatalf("destino inesperado: %+v", c)
	}
}

func TestTerminalAndFilesRequireConnection(t *testing.T) {
	e := newEnv(t)
	e.login()
	id := e.sshClient()
	for _, p := range []string{"/terminal", "/files", "/files/download?path=/etc/passwd"} {
		w := e.do("GET", "/clients/"+itoa(id)+p, nil, nil)
		if w.Code != http.StatusSeeOther || !strings.HasSuffix(w.Header().Get("Location"), "/ssh") {
			t.Errorf("%s sin conexión: %d %s", p, w.Code, w.Header().Get("Location"))
		}
	}
	if w := e.do("GET", "/clients/"+itoa(id)+"/ssh", nil, nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Clave pública de Selene") {
		t.Fatalf("página SSH: %d", w.Code)
	}
	// html/template escapa '+' y '/' de la clave; el navegador los muestra bien
	if !strings.Contains(html.UnescapeString(e.do("GET", "/clients/"+itoa(id)+"/ssh", nil, nil).Body.String()), e.srv.ssh.PublicKey()) {
		t.Fatal("debe mostrar la clave pública para instalar")
	}
}

// ---- archivos ----

func (e *env) connected(srv *sshxtest.Server) int64 {
	e.t.Helper()
	id := e.sshClient()
	if w := e.connect(id, srv, "pi", "pw"); w.Code != http.StatusSeeOther {
		e.t.Fatalf("conectar: %d\n%s", w.Code, w.Body)
	}
	return id
}

type part struct{ name, filename, value string }

func (e *env) upload(id int64, parts []part, hdr map[string]string) *httptest.ResponseRecorder {
	e.t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		if p.filename != "" || p.name == "file" {
			fw, _ := mw.CreateFormFile(p.name, p.filename)
			fw.Write([]byte(p.value))
		} else {
			mw.WriteField(p.name, p.value)
		}
	}
	mw.Close()
	r := httptest.NewRequest("POST", "/clients/"+itoa(id)+"/files/upload", &buf)
	r.Host, r.RemoteAddr = "macgtw.test", "10.90.0.12:5555"
	r.Header.Set("Content-Type", mw.FormDataContentType())
	r.AddCookie(e.cookie)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

func flashOf(w *httptest.ResponseRecorder) string {
	for _, c := range w.Result().Cookies() {
		if c.Name == "flash" {
			v, _ := url.QueryUnescape(c.Value)
			return v
		}
	}
	return ""
}

func TestFilesBrowseDownload(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "zeta.txt"), []byte("contenido-z"), 0o644)
	os.WriteFile(filepath.Join(dir, "Alfa.txt"), []byte("a"), 0o644)
	os.Mkdir(filepath.Join(dir, "subdir"), 0o755)
	os.Symlink(filepath.Join(dir, "subdir"), filepath.Join(dir, "enlace"))
	os.WriteFile(filepath.Join(dir, `<img src=x onerror=alert(1)>.txt`), []byte("x"), 0o644)

	base := "/clients/" + itoa(id) + "/files"
	w := e.do("GET", base+"?path="+url.QueryEscape(dir), nil, nil)
	b := w.Body.String()
	if w.Code != 200 || !strings.Contains(b, "subdir/") || !strings.Contains(b, "zeta.txt") {
		t.Fatalf("listado: %d\n%s", w.Code, b)
	}
	// directorios primero, luego archivos sin distinguir mayúsculas
	if !(strings.Index(b, "subdir/") < strings.Index(b, "Alfa.txt") && strings.Index(b, "Alfa.txt") < strings.Index(b, "zeta.txt")) {
		t.Error("orden esperado: directorios, luego archivos alfabéticamente")
	}
	if !strings.Contains(b, "enlace/") || !strings.Contains(b, `class="badge">enlace`) {
		t.Errorf("un enlace a directorio debe navegarse como directorio:\n%s", b)
	}
	if strings.Contains(b, "<img src=x") {
		t.Error("un nombre de archivo hostil debe escaparse")
	}

	// descarga
	w = e.do("GET", base+"/download?path="+url.QueryEscape(filepath.Join(dir, "zeta.txt")), nil, nil)
	if w.Code != 200 || w.Body.String() != "contenido-z" {
		t.Fatalf("descarga: %d %q", w.Code, w.Body)
	}
	h := w.Header()
	if !strings.HasPrefix(h.Get("Content-Disposition"), "attachment") || h.Get("Content-Type") != "application/octet-stream" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("cabeceras de descarga: %v", h)
	}
	for name, p := range map[string]string{"directorio": dir, "relativa": "etc/passwd", "raíz": "/", "inexistente": dir + "/nada", "vacía": ""} {
		if w := e.do("GET", base+"/download?path="+url.QueryEscape(p), nil, nil); w.Code == 200 {
			t.Errorf("descargar %s no debe dar 200", name)
		}
	}
	// ruta no absoluta en el listado cae al directorio inicial en vez de fallar
	if w := e.do("GET", base+"?path=../../etc", nil, nil); w.Code != 200 {
		t.Errorf("ruta relativa: %d", w.Code)
	}
}

func TestFilesUpload(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	csrf := part{"csrf", "", e.csrf}
	dirp := part{"dir", "", dir}

	// subida normal
	w := e.upload(id, []part{csrf, dirp, {"file", "nuevo.txt", "hola"}}, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(flashOf(w), "subido") {
		t.Fatalf("%d flash=%q", w.Code, flashOf(w))
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nuevo.txt")); string(b) != "hola" {
		t.Fatalf("contenido: %q", b)
	}

	// no pisa un archivo existente sin permiso
	w = e.upload(id, []part{csrf, dirp, {"file", "nuevo.txt", "otro"}}, nil)
	if !strings.Contains(flashOf(w), "ya existe") {
		t.Fatalf("flash=%q", flashOf(w))
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "nuevo.txt")); string(b) != "hola" {
		t.Fatal("no debe sobrescribir sin la casilla")
	}
	// con permiso sí
	w = e.upload(id, []part{csrf, dirp, {"overwrite", "", "1"}, {"file", "nuevo.txt", "reemplazo"}}, nil)
	if b, _ := os.ReadFile(filepath.Join(dir, "nuevo.txt")); string(b) != "reemplazo" {
		t.Fatalf("sobrescribir: %q", b)
	}

	// Un nombre con «..» no se "arregla": se rechaza entero y no se crea nada, ni
	// dentro del directorio ni por encima de él.
	parent := filepath.Dir(dir)
	before, _ := os.ReadDir(dir)
	for _, bad := range []string{"../../escape.txt", `..\..\win.txt`, "a/../../x.txt", "/abs.txt", "a//b.txt", "./c.txt", "..", "a/./b.txt"} {
		w = e.upload(id, []part{csrf, dirp, {"file", bad, "x"}}, nil)
		if !strings.Contains(flashOf(w), "inválido") {
			t.Errorf("%q: debe rechazarse como inválido, flash=%q", bad, flashOf(w))
		}
	}
	after, _ := os.ReadDir(dir)
	if len(after) != len(before) {
		t.Errorf("los nombres hostiles no deben crear nada en el directorio: %v", after)
	}
	for _, n := range []string{"escape.txt", "win.txt", "x.txt", "abs.txt"} {
		if _, err := os.Stat(filepath.Join(parent, n)); err == nil {
			t.Errorf("la subida escapó del directorio: %s en %s", n, parent)
		}
		if _, err := os.Stat(filepath.Join(filepath.Dir(parent), n)); err == nil {
			t.Errorf("la subida escapó dos niveles: %s", n)
		}
	}
}

func TestFilesUploadCSRFAndOrigin(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	exists := func(n string) bool { _, err := os.Stat(filepath.Join(dir, n)); return err == nil }

	cases := map[string]struct {
		parts []part
		hdr   map[string]string
		code  int
	}{
		"sin token":                 {[]part{{"dir", "", dir}, {"file", "a.txt", "x"}}, nil, 403},
		"token falso":               {[]part{{"csrf", "", "falso"}, {"dir", "", dir}, {"file", "b.txt", "x"}}, nil, 403},
		"token DESPUÉS del archivo": {[]part{{"dir", "", dir}, {"file", "c.txt", "x"}, {"csrf", "", e.csrf}}, nil, 403},
		"otro origen":               {[]part{{"csrf", "", e.csrf}, {"dir", "", dir}, {"file", "d.txt", "x"}}, map[string]string{"Origin": "https://evil.example"}, 403},
		"Origin null":               {[]part{{"csrf", "", e.csrf}, {"dir", "", dir}, {"file", "e.txt", "x"}}, map[string]string{"Origin": "null"}, 403},
	}
	for name, c := range cases {
		w := e.upload(id, c.parts, c.hdr)
		if w.Code != c.code {
			t.Errorf("%s: código %d, esperaba %d", name, w.Code, c.code)
		}
	}
	for _, n := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		if exists(n) {
			t.Errorf("%s no debió crearse", n)
		}
	}
}

func TestFilesUploadTooLargeLeavesNoPartialFile(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.Web.MaxUploadMB = 1
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	big := strings.Repeat("A", 3<<20)
	w := e.upload(id, []part{{"csrf", "", e.csrf}, {"dir", "", dir}, {"file", "grande.bin", big}}, nil)
	if !strings.Contains(flashOf(w), "falló") && !strings.Contains(flashOf(w), "grande") {
		t.Fatalf("debe avisar del fallo: flash=%q code=%d", flashOf(w), w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "grande.bin")); err == nil {
		t.Fatal("no debe quedar un archivo parcial")
	}
}

func TestFilesMkdirDelete(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	base := "/clients/" + itoa(id) + "/files"

	e.post(base+"/mkdir", url.Values{"dir": {dir}, "name": {"nueva"}})
	if st, err := os.Stat(filepath.Join(dir, "nueva")); err != nil || !st.IsDir() {
		t.Fatal("debe crear el directorio")
	}
	for _, bad := range []string{"a/b", "..", ".", "", `x\y`} {
		e.post(base+"/mkdir", url.Values{"dir": {dir}, "name": {bad}})
	}
	if es, _ := os.ReadDir(dir); len(es) != 1 {
		t.Fatalf("los nombres inválidos no deben crear nada: %v", es)
	}

	os.WriteFile(filepath.Join(dir, "nueva", "x"), []byte("1"), 0o644)
	w := e.post(base+"/delete", url.Values{"dir": {dir}, "path": {filepath.Join(dir, "nueva")}})
	if !strings.Contains(flashOf(w), "No se pudo") {
		t.Fatalf("un directorio no vacío no debe borrarse: flash=%q", flashOf(w))
	}
	if _, err := os.Stat(filepath.Join(dir, "nueva", "x")); err != nil {
		t.Fatal("no debe borrar contenido")
	}
	e.post(base+"/delete", url.Values{"dir": {dir}, "path": {filepath.Join(dir, "nueva", "x")}})
	e.post(base+"/delete", url.Values{"dir": {dir}, "path": {filepath.Join(dir, "nueva")}})
	if _, err := os.Stat(filepath.Join(dir, "nueva")); err == nil {
		t.Fatal("vacío ya, debe borrarse")
	}

	// Borrado recursivo: solo si se pide, y sin seguir enlaces simbólicos.
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "intacto"), []byte("1"), 0o644)
	tree := filepath.Join(dir, "arbol")
	os.MkdirAll(filepath.Join(tree, "a", "b"), 0o755)
	os.WriteFile(filepath.Join(tree, "a", "b", "f"), []byte("1"), 0o644)
	os.WriteFile(filepath.Join(tree, "g"), []byte("1"), 0o644)
	os.Symlink(outside, filepath.Join(tree, "a", "enlace"))
	os.Symlink(filepath.Join(outside, "intacto"), filepath.Join(tree, "enlace-archivo"))
	e.post(base+"/delete", url.Values{"dir": {dir}, "path": {tree}})
	if _, err := os.Stat(filepath.Join(tree, "g")); err != nil {
		t.Fatal("sin recursive=1 no debe borrar un directorio con contenido")
	}
	if pg := e.do("GET", base+"?path="+url.QueryEscape(dir), nil, nil).Body.String(); !strings.Contains(pg, `name="recursive"`) || !strings.Contains(pg, "todo su contenido") {
		t.Error("la página debe avisar que se borra todo el contenido")
	}
	w = e.post(base+"/delete", url.Values{"dir": {dir}, "path": {tree}, "recursive": {"1"}})
	if _, err := os.Stat(tree); err == nil {
		t.Fatalf("recursive=1 debe borrar el árbol: flash=%q", flashOf(w))
	}
	if _, err := os.Stat(filepath.Join(outside, "intacto")); err != nil {
		t.Fatal("el borrado siguió un enlace simbólico y borró fuera del árbol")
	}
	if w = e.post(base+"/delete", url.Values{"dir": {dir}, "path": {"/"}, "recursive": {"1"}}); !strings.Contains(flashOf(w), "inválida") {
		t.Fatalf("'/' no debe poder borrarse ni con recursive: %q", flashOf(w))
	}
	w = e.post(base+"/delete", url.Values{"dir": {dir}, "path": {"/"}})
	if !strings.Contains(flashOf(w), "inválida") {
		t.Fatalf("'/' no debe poder borrarse: %q", flashOf(w))
	}
	// sin CSRF, nada
	r := e.do("POST", base+"/delete", url.Values{"dir": {dir}, "path": {dir}}, nil)
	if r.Code != http.StatusForbidden {
		t.Fatalf("sin CSRF: %d", r.Code)
	}
}

// ---- terminal por websocket ----

func TestTerminalWebsocket(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/clients/" + itoa(id) + "/terminal/ws"
	host := strings.TrimPrefix(ts.URL, "http://")
	hdr := func(origin string) http.Header {
		h := http.Header{}
		h.Set("Cookie", e.cookie.Name+"="+e.cookie.Value)
		if origin != "" {
			h.Set("Origin", origin)
		}
		return h
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	// orígenes y sesión: rechazos antes de abrir el websocket
	for name, h := range map[string]http.Header{
		"origen ajeno": hdr("https://evil.example"),
		"sin Origin":   hdr(""),
		"Origin null":  hdr("null"),
		"sin sesión":   {"Origin": {"http://" + host}},
	} {
		if c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: h}); err == nil {
			c.CloseNow()
			t.Errorf("%s: no debe abrir el websocket", name)
		}
	}

	c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: hdr("http://" + host)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	start, _ := json.Marshal(map[string]any{"type": "start", "cols": 90, "rows": 20})
	c.Write(ctx, websocket.MessageText, start)

	readUntil := func(want string) string {
		t.Helper()
		var acc strings.Builder
		for !strings.Contains(acc.String(), want) {
			typ, data, err := c.Read(ctx)
			if err != nil {
				t.Fatalf("esperando %q (leído %q): %v", want, acc.String(), err)
			}
			if typ == websocket.MessageBinary {
				acc.Write(data)
			}
		}
		return acc.String()
	}
	readUntil("bienvenido")
	if cols, rows := srv.Size(); cols != 90 || rows != 20 {
		t.Fatalf("tamaño inicial del pty: %dx%d", cols, rows)
	}

	c.Write(ctx, websocket.MessageBinary, []byte("hola"))
	readUntil("eco:hola")

	resize, _ := json.Marshal(map[string]any{"type": "resize", "cols": 120, "rows": 33})
	c.Write(ctx, websocket.MessageText, resize)
	deadline := time.Now().Add(3 * time.Second)
	for {
		if cols, rows := srv.Size(); cols == 120 && rows == 33 {
			break
		}
		if time.Now().After(deadline) {
			cols, rows := srv.Size()
			t.Fatalf("resize no llegó: %dx%d", cols, rows)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// un mensaje de control inválido no debe romper la sesión
	c.Write(ctx, websocket.MessageText, []byte("{no es json"))
	c.Write(ctx, websocket.MessageBinary, []byte("sigue"))
	readUntil("eco:sigue")

	// terminar el shell avisa al navegador
	c.Write(ctx, websocket.MessageBinary, []byte("exit\r"))
	gotExit := false
	for !gotExit {
		typ, data, err := c.Read(ctx)
		if err != nil {
			break
		}
		if typ == websocket.MessageText && strings.Contains(string(data), `"exit"`) {
			gotExit = true
		}
	}
	if !gotExit {
		t.Fatal("debe avisar el fin de la sesión")
	}
}

func TestTerminalWebsocketRequiresStartAndConnection(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.sshClient()
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/clients/" + itoa(id) + "/terminal/ws"
	h := http.Header{}
	h.Set("Cookie", e.cookie.Name+"="+e.cookie.Value)
	h.Set("Origin", ts.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// sin conexión SSH
	if c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: h}); err == nil {
		c.CloseNow()
		t.Fatal("sin conexión SSH no debe abrir")
	}
	// con conexión, pero sin mensaje de inicio válido
	e.connect(id, srv, "pi", "pw")
	c, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{HTTPHeader: h})
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseNow()
	c.Write(ctx, websocket.MessageBinary, []byte("ls\n")) // sin 'start'
	if _, _, err := c.Read(ctx); err == nil {
		t.Fatal("sin mensaje de inicio la sesión debe cerrarse")
	}
}

func TestSSHPagesRender(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	for _, p := range []string{"/ssh", "/terminal", "/files"} {
		w := e.do("GET", "/clients/"+itoa(id)+p, nil, nil)
		if w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	w := e.do("GET", "/clients/"+itoa(id)+"/terminal", nil, nil)
	if !strings.Contains(w.Header().Get("Content-Security-Policy"), "style-src 'self' 'unsafe-inline'") || !strings.Contains(w.Header().Get("Content-Security-Policy"), "script-src 'self'") {
		t.Errorf("CSP del terminal: %q", w.Header().Get("Content-Security-Policy"))
	}
	// el resto de las páginas conserva la CSP estricta
	if strings.Contains(e.do("GET", "/clients/"+itoa(id)+"/files", nil, nil).Header().Get("Content-Security-Policy"), "unsafe-inline") {
		t.Error("solo el terminal puede relajar el estilo")
	}
	if strings.Contains(e.logs.String(), "level=ERROR") {
		t.Fatalf("errores de renderizado:\n%s", e.logs)
	}
	_ = store.StateEnabled
}
