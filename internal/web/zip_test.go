package web

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"selene/internal/sshx/sshxtest"
)

func (e *env) zipGet(id int64, dir string) (int, http.Header, []byte) {
	e.t.Helper()
	w := e.do("GET", "/clients/"+itoa(id)+"/files/zip?path="+url.QueryEscape(dir), nil, nil)
	return w.Code, w.Header(), w.Body.Bytes()
}

func openZip(t *testing.T, b []byte) map[string]*zip.File {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("no es un zip válido: %v (%d bytes)", err, len(b))
	}
	m := map[string]*zip.File{}
	for _, f := range zr.File {
		m[f.Name] = f
	}
	return m
}

func zbody(t *testing.T, f *zip.File) string {
	t.Helper()
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestZipDownloadOfADirectory(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	root := filepath.Join(t.TempDir(), "mi proyecto")
	wfile(t, root, "a.txt", "hola")
	wfile(t, root, "sub/b.txt", strings.Repeat("b", 5000))
	os.MkdirAll(filepath.Join(root, "vacio"), 0o755)
	wfile(t, root, `..\..\evil.exe`, "malo") // nombre válido en Linux, peligroso al extraer en Windows
	os.Chmod(filepath.Join(root, "a.txt"), 0o750)
	outside := t.TempDir()
	wfile(t, outside, "secreto.txt", "NO INCLUIR")
	os.Symlink(outside, filepath.Join(root, "enlace-a-fuera"))
	os.Symlink("/etc/passwd", filepath.Join(root, "enlace-a-archivo"))
	unreadable := os.Geteuid() != 0
	if unreadable {
		wfile(t, root, "ilegible.txt", "x")
		os.Chmod(filepath.Join(root, "ilegible.txt"), 0)
	}

	code, h, body := e.zipGet(id, root)
	if code != 200 {
		t.Fatalf("%d\n%s", code, body)
	}
	if h.Get("Content-Type") != "application/zip" || !strings.Contains(h.Get("Content-Disposition"), "attachment") ||
		!strings.Contains(h.Get("Content-Disposition"), "mi proyecto.zip") || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("cabeceras: %v", h)
	}
	z := openZip(t, body)
	for _, want := range []string{"mi proyecto/", "mi proyecto/a.txt", "mi proyecto/sub/", "mi proyecto/sub/b.txt", "mi proyecto/vacio/"} {
		if z[want] == nil {
			t.Errorf("falta %q en %v", want, mapKeys(z))
		}
	}
	if zbody(t, z["mi proyecto/a.txt"]) != "hola" || len(zbody(t, z["mi proyecto/sub/b.txt"])) != 5000 {
		t.Error("contenido incorrecto")
	}
	if z["mi proyecto/a.txt"].Mode().Perm() != 0o750 {
		t.Errorf("debe conservar el permiso ejecutable: %v", z["mi proyecto/a.txt"].Mode())
	}
	for n := range z {
		if strings.ContainsAny(n, `\:`) || strings.Contains(n, "secreto") {
			t.Errorf("entrada insegura o fuera del directorio: %q", n)
		}
		for _, comp := range strings.Split(strings.TrimSuffix(n, "/"), "/") {
			if comp == ".." || comp == "." || comp == "" {
				t.Errorf("componente peligroso en %q", n)
			}
		}
	}
	notes := zbody(t, z["mi proyecto/LEEME-ELEMENTOS-OMITIDOS-POR-SELENE.txt"])
	for _, want := range []string{"enlace-a-fuera", "enlace-a-archivo", "enlace simbólico", `..\..\evil.exe`} {
		if !strings.Contains(notes, want) {
			t.Errorf("el aviso debe mencionar %q:\n%s", want, notes)
		}
	}
	if unreadable && !strings.Contains(notes, "ilegible.txt") {
		t.Errorf("un archivo ilegible debe quedar anotado:\n%s", notes)
	}
	if !strings.Contains(e.logs.String(), "zip terminado") {
		t.Error("debe registrar la descarga")
	}
}

func TestZipRejectsBadRequests(t *testing.T) {
	e := newEnv(t)
	if w := e.do("GET", "/clients/1/files/zip?path=/tmp", nil, nil); w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/login" {
		t.Fatalf("sin sesión: %d", w.Code)
	}
	e.login()
	id := e.sshClient()
	if code, h, _ := e.zipGet(id, "/tmp"); code != http.StatusSeeOther || !strings.HasSuffix(h.Get("Location"), "/ssh") {
		t.Fatalf("sin conexión SSH debe pedirla: %d %v", code, h.Get("Location"))
	}
	srv := sshxtest.New(t, "pw")
	id = e.connected(srv)
	dir := t.TempDir()
	wfile(t, dir, "f.txt", "x")
	for name, p := range map[string]string{"raíz": "/", "vacía": "", "relativa": "etc/passwd", "archivo": filepath.Join(dir, "f.txt")} {
		if code, _, _ := e.zipGet(id, p); code != 400 {
			t.Errorf("%s: %d, esperaba 400", name, code)
		}
	}
	if code, _, _ := e.zipGet(id, filepath.Join(dir, "no-existe")); code != 404 {
		t.Errorf("inexistente: %d", code)
	}
	// un directorio vacío es válido: un zip con solo la carpeta
	empty := filepath.Join(dir, "vacio")
	os.Mkdir(empty, 0o755)
	code, _, body := e.zipGet(id, empty)
	if code != 200 || openZip(t, body)["vacio/"] == nil {
		t.Errorf("directorio vacío: %d", code)
	}
}

func TestZipTooLargeIsRefusedBeforeStreaming(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.Web.MaxZipMB = 1
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	wfile(t, dir, "grande.bin", strings.Repeat("x", 2<<20))
	code, h, body := e.zipGet(id, dir)
	if code != http.StatusRequestEntityTooLarge || h.Get("Content-Type") == "application/zip" {
		t.Fatalf("debe rechazar con 413 y sin zip: %d %v", code, h.Get("Content-Type"))
	}
	if !strings.Contains(string(body), "web.max_zip_mb") {
		t.Errorf("el mensaje debe decir cómo ajustar el límite:\n%s", body)
	}
	if _, err := zip.NewReader(bytes.NewReader(body), int64(len(body))); err == nil {
		t.Error("no debe enviarse ningún zip")
	}
}

func TestZipDoesNotFollowSymlinkedDirectories(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	root, secret := t.TempDir(), t.TempDir()
	wfile(t, secret, "clave.pem", "PRIVADA")
	wfile(t, root, "ok.txt", "ok")
	os.Symlink(secret, filepath.Join(root, "atajo"))
	_, _, body := e.zipGet(id, root)
	for n, f := range openZip(t, body) {
		if strings.Contains(n, "clave") || strings.Contains(zbody(t, f), "PRIVADA") {
			t.Fatalf("se coló contenido de fuera del directorio: %s", n)
		}
	}
}

// ---- subida de directorios ----

func TestUploadDirectoryKeepsStructure(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	csrf, dirp := part{"csrf", "", e.csrf}, part{"dir", "", dir}

	w := e.upload(id, []part{csrf, dirp,
		{"file", "proyecto/main.go", "package main"},
		{"file", "proyecto/sub/util.go", "package sub"},
		{"file", "proyecto/sub/deep/er/x.txt", "hondo"},
		{"file", "proyecto/con espacios/ñandú.txt", "acentos"},
	}, nil)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(flashOf(w), "ok:4 subido(s)") {
		t.Fatalf("%d flash=%q", w.Code, flashOf(w))
	}
	got := readTree(t, dir)
	want := map[string]string{
		"proyecto/main.go": "package main", "proyecto/sub/util.go": "package sub",
		"proyecto/sub/deep/er/x.txt": "hondo", "proyecto/con espacios/ñandú.txt": "acentos",
	}
	if len(got) != len(want) {
		t.Fatalf("estructura: %v", got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: %q", k, got[k])
		}
	}

	// repetir: se omiten los existentes y se avisa; con sobrescribir se reemplazan
	w = e.upload(id, []part{csrf, dirp, {"file", "proyecto/main.go", "NUEVO"}, {"file", "proyecto/otro.go", "otro"}}, nil)
	if !strings.Contains(flashOf(w), "1 ya existían") || !strings.Contains(flashOf(w), "1 subido(s)") {
		t.Errorf("flash=%q", flashOf(w))
	}
	if readTree(t, dir)["proyecto/main.go"] != "package main" {
		t.Error("sin la casilla no debe pisar lo existente")
	}
	e.upload(id, []part{csrf, dirp, {"overwrite", "", "1"}, {"file", "proyecto/main.go", "NUEVO"}}, nil)
	if readTree(t, dir)["proyecto/main.go"] != "NUEVO" {
		t.Error("con la casilla debe reemplazar")
	}
}

func TestUploadDirectoryHostileEntriesDoNotStopTheRest(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	base := t.TempDir()
	dir := filepath.Join(base, "destino")
	os.Mkdir(dir, 0o755)
	csrf, dirp := part{"csrf", "", e.csrf}, part{"dir", "", dir}
	wfile(t, dir, "proy/es-archivo", "soy un archivo") // un archivo donde se espera un directorio

	w := e.upload(id, []part{csrf, dirp,
		{"file", "proy/bueno1.txt", "1"},
		{"file", "../escape.txt", "x"},
		{"file", "proy/../../escape2.txt", "x"},
		{"file", "/abs.txt", "x"},
		{"file", "proy/es-archivo/dentro.txt", "x"},
		{"file", "proy/bueno2.txt", "2"},
	}, nil)
	f := flashOf(w)
	if !strings.HasPrefix(f, "warn:") || !strings.Contains(f, "2 subido(s)") || !strings.Contains(f, "4 con error") {
		t.Fatalf("flash=%q", f)
	}
	got := readTree(t, dir)
	if got["proy/bueno1.txt"] != "1" || got["proy/bueno2.txt"] != "2" {
		t.Errorf("lo bueno debe subirse pese a los errores: %v", got)
	}
	for _, n := range []string{"escape.txt", "escape2.txt", "abs.txt"} {
		for _, d := range []string{dir, base, filepath.Dir(base)} {
			if _, err := os.Stat(filepath.Join(d, n)); err == nil {
				t.Errorf("escapó: %s en %s", n, d)
			}
		}
	}
	if got["proy/es-archivo"] != "soy un archivo" {
		t.Error("no debe tocar el archivo existente")
	}
}

func TestUploadDirectoryCSRFStillFirst(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	w := e.upload(id, []part{{"dir", "", dir}, {"file", "p/a.txt", "x"}, {"csrf", "", e.csrf}}, nil)
	if w.Code != http.StatusForbidden || len(readTree(t, dir)) != 0 {
		t.Fatalf("token después de los archivos debe rechazarse: %d %v", w.Code, readTree(t, dir))
	}
	// el token ya validado cubre todos los archivos siguientes, pero uno falso no pasa
	w = e.upload(id, []part{{"csrf", "", "falso"}, {"dir", "", dir}, {"file", "p/a.txt", "x"}}, nil)
	if w.Code != http.StatusForbidden || len(readTree(t, dir)) != 0 {
		t.Fatalf("token falso: %d", w.Code)
	}
}

func TestUploadSeveralPlainFilesAndFileLimit(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	csrf, dirp := part{"csrf", "", e.csrf}, part{"dir", "", dir}
	w := e.upload(id, []part{csrf, dirp, {"file", "uno.txt", "1"}, {"file", "dos.txt", "2"}}, nil)
	if !strings.HasPrefix(flashOf(w), "ok:2 subido(s)") || len(readTree(t, dir)) != 2 {
		t.Fatalf("flash=%q %v", flashOf(w), readTree(t, dir))
	}
	old := maxUploadFiles
	maxUploadFiles = 3
	defer func() { maxUploadFiles = old }()
	dir2 := t.TempDir()
	parts := []part{csrf, {"dir", "", dir2}}
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		parts = append(parts, part{"file", n + ".txt", n})
	}
	w = e.upload(id, parts, nil)
	if len(readTree(t, dir2)) != 3 || !strings.Contains(flashOf(w), "máximo de 3 archivos") {
		t.Fatalf("debe cortar en el tope: %v flash=%q", readTree(t, dir2), flashOf(w))
	}
}

func TestUploadOverLimitKeepsEarlierFilesAndDropsThePartialOne(t *testing.T) {
	e := newEnv(t)
	e.srv.cfg.Web.MaxUploadMB = 1 // cuerpo máximo 1 MiB + 1 MiB de margen
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	big := strings.Repeat("A", 700<<10)
	w := e.upload(id, []part{{"csrf", "", e.csrf}, {"dir", "", dir},
		{"file", "p/uno.bin", big}, {"file", "p/dos.bin", big}, {"file", "p/tres.bin", big}}, nil)
	got := readTree(t, dir)
	if _, ok := got["p/uno.bin"]; !ok {
		t.Errorf("lo anterior al corte debe conservarse: %v", keysStr(got))
	}
	if _, ok := got["p/tres.bin"]; ok {
		t.Error("el archivo cortado a la mitad no debe quedar")
	}
	if !strings.Contains(flashOf(w), "interrumpió") && !strings.Contains(flashOf(w), "máximo") {
		t.Errorf("debe explicar el corte: %q", flashOf(w))
	}
}

func mapKeys(m map[string]*zip.File) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

func keysStr(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	return k
}

// Si la lectura falla a mitad de un archivo (cae la conexión con el cliente)
// el servidor ya envió las cabeceras con 200: la única forma honesta de avisar
// es cortar la conexión, para que el navegador marque la descarga como fallida
// en lugar de entregar un zip truncado que parezca válido.
func TestZipAbortsTheConnectionWhenReadingFailsMidFile(t *testing.T) {
	e := newEnv(t)
	e.login()
	srv := sshxtest.New(t, "pw")
	id := e.connected(srv)
	dir := t.TempDir()
	big := make([]byte, 48<<20)
	rand.Read(big) // incompresible: el flujo no se acaba antes de poder cortar
	if err := os.WriteFile(filepath.Join(dir, "grande.bin"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(e.h)
	defer ts.Close()
	req, _ := http.NewRequest("GET", ts.URL+"/clients/"+itoa(id)+"/files/zip?path="+url.QueryEscape(dir), nil)
	req.AddCookie(e.cookie)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("%d", resp.StatusCode)
	}
	head := make([]byte, 64<<10)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		t.Fatalf("debía empezar a llegar: %v", err)
	}
	e.srv.ssh.Close(id) // se cae la conexión con el cliente a mitad del archivo
	n, err := io.Copy(io.Discard, resp.Body)
	if err == nil {
		t.Fatalf("la descarga cortada debe terminar en error (leyó %d bytes más y cerró bien): sería un zip truncado que parece válido", n)
	}
	if n >= int64(len(big)) {
		t.Fatalf("no debió completar el archivo: %d bytes", n)
	}
	if !strings.Contains(e.logs.String(), "zip interrumpido") {
		t.Errorf("debe registrar la interrupción:\n%s", e.logs)
	}
}
