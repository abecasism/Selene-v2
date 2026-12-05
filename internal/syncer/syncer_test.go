package syncer

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- utilidades sobre directorios reales ----

func write(t *testing.T, root, rel, content string, mtime time.Time) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		os.Chtimes(p, mtime, mtime)
	}
}

// tree devuelve "ruta" -> contenido ("<dir>" para directorios), sin seguir enlaces.
func tree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		switch {
		case d.Type()&fs.ModeSymlink != 0:
			out[rel] = "<link>"
		case d.IsDir():
			out[rel] = "<dir>"
		default:
			b, _ := os.ReadFile(p)
			out[rel] = string(b)
		}
		return nil
	})
	return out
}

func local(t *testing.T, dir string, strict bool) *LocalFS {
	t.Helper()
	l, err := OpenLocal(dir, dir, strict)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func run(t *testing.T, src, dst FS, opt Options) (*Plan, Result) {
	t.Helper()
	p, err := BuildPlan(context.Background(), src, dst, opt)
	if err != nil {
		t.Fatal(err)
	}
	return p, Execute(context.Background(), p, src, dst, nil)
}

func eqTrees(t *testing.T, a, b map[string]string) {
	t.Helper()
	ka, kb := keys(a), keys(b)
	if strings.Join(ka, ",") != strings.Join(kb, ",") {
		t.Fatalf("árboles distintos:\n%v\n%v", ka, kb)
	}
	for k, v := range a {
		if b[k] != v {
			t.Fatalf("%s: %q != %q", k, v, b[k])
		}
	}
}

func keys(m map[string]string) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

var t0 = time.Unix(1_700_000_000, 0)

// ---- comportamiento principal ----

func TestMirrorAndIdempotence(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "a/b/c.txt", "ccc", t0)
	write(t, s, "d.txt", "ddd", t0)
	os.MkdirAll(filepath.Join(s, "vacio"), 0o755)
	write(t, d, "viejo.txt", "sobra", t0)
	write(t, d, "dir-viejo/x/y.txt", "sobra", t0)
	write(t, d, "d.txt", "versión anterior distinta", t0.Add(-time.Hour))

	p, res := run(t, local(t, s, false), local(t, d, false), Options{})
	if res.Failed() || res.Cancelled {
		t.Fatalf("errores: %v", res.Errors)
	}
	if p.Stats.Delete != 4 { // viejo.txt, y.txt, x, dir-viejo
		t.Errorf("borrados esperados 4, got %d (%+v)", p.Stats.Delete, p.Stats)
	}
	eqTrees(t, tree(t, s), tree(t, d))

	// el mtime se conserva, así que la segunda corrida no encuentra diferencias
	p2, _ := run(t, local(t, s, false), local(t, d, false), Options{})
	if p2.Changes() {
		t.Fatalf("debe ser idempotente, hay cambios: %+v", p2.Stats)
	}
	fi, _ := os.Stat(filepath.Join(d, "a/b/c.txt"))
	if fi.ModTime().Unix() != t0.Unix() {
		t.Errorf("mtime no conservado: %v", fi.ModTime())
	}
}

func TestChangeDetection(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "mismo.txt", "igual", t0)
	write(t, d, "mismo.txt", "igual", t0.Add(time.Second)) // dentro de la tolerancia
	write(t, s, "mtime.txt", "igual", t0)
	write(t, d, "mtime.txt", "igual", t0.Add(time.Hour)) // otra fecha, mismo tamaño: se actualiza
	write(t, s, "tam.txt", "largo!", t0)
	write(t, d, "tam.txt", "corto", t0)
	p, _ := run(t, local(t, s, false), local(t, d, false), Options{})
	if p.Stats.Unchanged != 1 || p.Stats.Update != 2 || p.Stats.Copy != 0 {
		t.Fatalf("%+v", p.Stats)
	}
}

func TestTypeConflicts(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "x/dentro.txt", "1", t0) // en el origen es directorio
	write(t, d, "x", "soy archivo", t0)  // en el destino es archivo
	write(t, s, "y", "soy archivo", t0)  // en el origen es archivo
	write(t, d, "y/dentro.txt", "1", t0) // en el destino es directorio con contenido
	_, res := run(t, local(t, s, false), local(t, d, false), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	eqTrees(t, tree(t, s), tree(t, d))
}

func TestExcludesAreNotCopiedNorDeleted(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "src/main.go", "x", t0)
	write(t, s, "node_modules/pkg/i.js", "no se copia", t0)
	write(t, s, "debug.log", "no se copia", t0)
	write(t, d, "node_modules/otro/z.js", "propio del destino", t0)
	write(t, d, "carpeta/.git/HEAD", "protegido", t0)
	write(t, d, "carpeta/sobra.txt", "se borra", t0)
	write(t, d, "app.log", "x", t0)
	_, res := run(t, local(t, s, false), local(t, d, false), Options{Excludes: []string{"node_modules", ".git", "*.log"}})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	got := tree(t, d)
	if got["node_modules/otro/z.js"] != "propio del destino" {
		t.Error("lo excluido del destino no debe borrarse")
	}
	if got["carpeta/.git/HEAD"] != "protegido" {
		t.Error("un excluido dentro de un directorio a borrar debe conservarse")
	}
	if _, ok := got["carpeta/sobra.txt"]; ok {
		t.Error("lo no excluido de ese directorio sí se borra")
	}
	if _, ok := got["carpeta"]; !ok {
		t.Error("el directorio que contiene un excluido no debe borrarse")
	}
	if _, ok := got["debug.log"]; ok {
		t.Error("un excluido del origen no debe copiarse")
	}
	if got["app.log"] != "x" {
		t.Error("*.log excluido: app.log del destino se conserva")
	}
	if _, ok := got["node_modules/pkg/i.js"]; ok {
		t.Error("node_modules del origen no debe copiarse")
	}
}

func TestSymlinksAreNeverFollowedOrCopied(t *testing.T) {
	s, d, outside := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, outside, "secreto.txt", "NO TOCAR", t0)
	write(t, s, "real.txt", "r", t0)
	os.Symlink(filepath.Join(outside, "secreto.txt"), filepath.Join(s, "enlace-a-secreto"))
	// destino: un enlace a un directorio externo, que no existe en el origen
	os.Symlink(outside, filepath.Join(d, "enlace-a-fuera"))

	p, res := run(t, local(t, s, false), local(t, d, false), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if _, err := os.Lstat(filepath.Join(d, "enlace-a-secreto")); err == nil {
		t.Error("un enlace del origen no debe copiarse")
	}
	if _, err := os.Lstat(filepath.Join(d, "enlace-a-fuera")); err == nil {
		t.Error("el enlace sobrante del destino debe borrarse")
	}
	if b, _ := os.ReadFile(filepath.Join(outside, "secreto.txt")); string(b) != "NO TOCAR" {
		t.Fatal("se tocó el contenido apuntado por un enlace")
	}
	if len(tree(t, outside)) != 1 {
		t.Fatal("se borró contenido fuera del destino")
	}
	skipped := 0
	for _, a := range p.Actions {
		if a.Kind == KSkip {
			skipped++
		}
	}
	if skipped != 1 {
		t.Errorf("el enlace del origen debe figurar como omitido: %d", skipped)
	}
}

func TestSymlinkInDestinationCannotRedirectWrites(t *testing.T) {
	// El destino tiene un enlace llamado "dir" que apunta fuera de su raíz; el
	// origen tiene un directorio "dir" con un archivo. El archivo debe quedar
	// dentro de la raíz del destino, jamás en el directorio externo.
	s, d, outside := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, s, "dir/nuevo.txt", "contenido", t0)
	os.Symlink(outside, filepath.Join(d, "dir"))
	_, res := run(t, local(t, s, false), local(t, d, false), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if len(tree(t, outside)) != 0 {
		t.Fatalf("se escribió fuera de la raíz: %v", tree(t, outside))
	}
	if tree(t, d)["dir/nuevo.txt"] != "contenido" {
		t.Fatalf("destino: %v", tree(t, d))
	}
}

func TestDangerDetection(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, d, "a.txt", "1", t0)
	p, _ := BuildPlan(context.Background(), local(t, s, false), local(t, d, false), Options{})
	if !p.Dangerous() || !strings.Contains(p.Danger[0], "vacío") {
		t.Fatalf("origen vacío debe ser peligroso: %+v", p.Danger)
	}

	s2, d2 := t.TempDir(), t.TempDir()
	write(t, s2, "queda.txt", "1", t0)
	for i := 0; i < 12; i++ {
		write(t, d2, "sobra"+string(rune('a'+i))+".txt", "x", t0)
	}
	p, _ = BuildPlan(context.Background(), local(t, s2, false), local(t, d2, false), Options{})
	if !p.Dangerous() {
		t.Fatalf("borrar la mayoría debe ser peligroso: %+v", p.Stats)
	}

	s3, d3 := t.TempDir(), t.TempDir()
	write(t, s3, "a.txt", "1", t0)
	write(t, d3, "a.txt", "1", t0)
	write(t, d3, "b.txt", "1", t0)
	p, _ = BuildPlan(context.Background(), local(t, s3, false), local(t, d3, false), Options{})
	if p.Dangerous() {
		t.Fatalf("un borrado pequeño no es peligroso: %+v", p.Danger)
	}
}

func TestStrictWindowsNames(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	ok := []string{"normal.txt", "con espacios.txt", "ñandú.txt", "a.b.c"}
	bad := []string{"a:b.txt", "CON", "nul.txt", "x.", "trail ", `back\slash`, "COM1.log", "q?.txt", "<x>"}
	for _, n := range append(ok, bad...) {
		write(t, s, n, "x", t0)
	}
	// colisión por mayúsculas entre dos archivos del origen
	write(t, s, "Mayus.txt", "1", t0)
	write(t, s, "mayus.txt", "2", t0)
	p, res := run(t, local(t, s, false), local(t, d, true), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	got := tree(t, d)
	for _, n := range ok {
		if _, found := got[n]; !found {
			t.Errorf("%q debe copiarse", n)
		}
	}
	for _, n := range bad {
		if _, found := got[n]; found {
			t.Errorf("%q no es válido en Windows y no debe copiarse", n)
		}
	}
	if (got["Mayus.txt"] != "" && got["mayus.txt"] != "") || (got["Mayus.txt"] == "" && got["mayus.txt"] == "") {
		t.Errorf("de la colisión debe quedar exactamente uno: %v", got)
	}
	if len(p.Warnings) < len(bad) {
		t.Errorf("cada descarte debe explicarse: %d avisos", len(p.Warnings))
	}
}

func TestCaseInsensitiveDestinationMatchesExisting(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "Archivo.TXT", "nuevo contenido", t0)
	write(t, d, "archivo.txt", "viejo", t0.Add(-time.Hour))
	p, res := run(t, local(t, s, false), local(t, d, true), Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if p.Stats.Update != 1 || p.Stats.Copy != 0 || p.Stats.Delete != 0 {
		t.Fatalf("debe actualizar el existente, no duplicar ni borrar: %+v", p.Stats)
	}
	if es, _ := os.ReadDir(d); len(es) != 1 {
		t.Fatalf("debe quedar un solo archivo: %v", es)
	}
}

func TestDigest(t *testing.T) {
	s, d := t.TempDir(), t.TempDir()
	write(t, s, "a", "1", t0)
	p1, _ := BuildPlan(context.Background(), local(t, s, false), local(t, d, false), Options{})
	p2, _ := BuildPlan(context.Background(), local(t, s, false), local(t, d, false), Options{})
	if p1.Digest != p2.Digest || p1.Digest == "" {
		t.Fatal("el digest debe ser estable")
	}
	write(t, s, "b", "2", t0)
	p3, _ := BuildPlan(context.Background(), local(t, s, false), local(t, d, false), Options{})
	if p3.Digest == p1.Digest {
		t.Fatal("un cambio en el origen debe cambiar el digest")
	}
}

// ---- sistema de archivos en memoria para inyectar casos difíciles ----

type memFS struct {
	mu       sync.Mutex
	dirs     map[string][]Entry
	files    map[string][]byte
	failRead map[string]error // ReadDir de esta ruta falla
	failOpen map[string]error // Open de esta ruta falla
	cutAfter map[string]int   // Open devuelve error tras N bytes
	ci       bool
	strict   func(string) error
	removed  []string
}

func newMem() *memFS {
	return &memFS{dirs: map[string][]Entry{"": nil}, files: map[string][]byte{},
		failRead: map[string]error{}, failOpen: map[string]error{}, cutAfter: map[string]int{}}
}

func (m *memFS) addFile(dir, name, content string, mtime time.Time) {
	m.dirs[dir] = append(m.dirs[dir], Entry{Name: name, Size: int64(len(content)), ModTime: mtime, Mode: 0o644})
	p := name
	if dir != "" {
		p = dir + "/" + name
	}
	m.files[p] = []byte(content)
}

func (m *memFS) addDir(dir, name string) string {
	m.dirs[dir] = append(m.dirs[dir], Entry{Name: name, IsDir: true, Mode: fs.ModeDir | 0o755})
	p := join(dir, name)
	if _, ok := m.dirs[p]; !ok {
		m.dirs[p] = nil
	}
	return p
}

func (m *memFS) Label() string { return "mem" }
func (m *memFS) ReadDir(rel string) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.failRead[rel]; e != nil {
		return nil, e
	}
	es, ok := m.dirs[rel]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]Entry(nil), es...), nil
}

type cutReader struct {
	b    []byte
	cut  int
	read int
}

func (c *cutReader) Read(p []byte) (int, error) {
	if c.read >= c.cut {
		return 0, errors.New("conexión cortada")
	}
	n := copy(p, c.b[c.read:min(c.cut, len(c.b))])
	c.read += n
	return n, nil
}
func (c *cutReader) Close() error { return nil }

func (m *memFS) Open(rel string) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.failOpen[rel]; e != nil {
		return nil, e
	}
	b, ok := m.files[rel]
	if !ok {
		return nil, fs.ErrNotExist
	}
	if n, cut := m.cutAfter[rel]; cut {
		return &cutReader{b: b, cut: n}, nil
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

type memWriter struct {
	m   *memFS
	rel string
	buf bytes.Buffer
}

func (w *memWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *memWriter) Close() error {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	w.m.files[w.rel] = w.buf.Bytes()
	return nil
}

func (m *memFS) Create(rel string) (io.WriteCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.files[rel]; ok {
		return nil, fs.ErrExist
	}
	dir, name := splitRel(rel)
	m.dirs[dir] = append(m.dirs[dir], Entry{Name: name, Mode: 0o644, ModTime: time.Now()})
	m.files[rel] = nil
	return &memWriter{m: m, rel: rel}, nil
}

func splitRel(rel string) (string, string) {
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		return rel[:i], rel[i+1:]
	}
	return "", rel
}

func (m *memFS) Mkdir(rel string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, name := splitRel(rel)
	m.dirs[dir] = append(m.dirs[dir], Entry{Name: name, IsDir: true, Mode: fs.ModeDir | 0o755})
	m.dirs[rel] = nil
	return nil
}

func (m *memFS) Remove(rel string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, name := splitRel(rel)
	es := m.dirs[dir]
	for i, e := range es {
		if e.Name == name {
			m.dirs[dir] = append(es[:i:i], es[i+1:]...)
			delete(m.files, rel)
			delete(m.dirs, rel)
			m.removed = append(m.removed, rel)
			return nil
		}
	}
	return fs.ErrNotExist
}

func (m *memFS) Rename(o, n string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	od, on := splitRel(o)
	nd, nn := splitRel(n)
	var ent Entry
	es := m.dirs[od]
	for i, e := range es {
		if e.Name == on {
			ent = e
			m.dirs[od] = append(es[:i:i], es[i+1:]...)
		}
	}
	// reemplazar el destino si existe
	ds := m.dirs[nd]
	for i, e := range ds {
		if e.Name == nn {
			m.dirs[nd] = append(ds[:i:i], ds[i+1:]...)
			break
		}
	}
	ent.Name = nn
	ent.Size = int64(len(m.files[o]))
	m.dirs[nd] = append(m.dirs[nd], ent)
	m.files[n] = m.files[o]
	delete(m.files, o)
	return nil
}

func (m *memFS) SetMeta(rel string, mtime time.Time, mode fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	dir, name := splitRel(rel)
	for i, e := range m.dirs[dir] {
		if e.Name == name {
			m.dirs[dir][i].ModTime = mtime
		}
	}
	return nil
}
func (m *memFS) CaseInsensitive() bool { return m.ci }
func (m *memFS) KeepsMode() bool       { return true }
func (m *memFS) CheckName(n string) error {
	if m.strict != nil {
		return m.strict(n)
	}
	return validName(n)
}

func TestHostileSourceNamesAreDropped(t *testing.T) {
	src := newMem()
	src.addFile("", "ok.txt", "bien", t0)
	for _, bad := range []string{"../escape.txt", "a/b.txt", "..", ".", "", "nul\x00byte", "/abs"} {
		src.dirs[""] = append(src.dirs[""], Entry{Name: bad, Size: 1, Mode: 0o644, ModTime: t0})
		src.files[bad] = []byte("x")
	}
	dst := newMem()
	p, res := run(t, src, dst, Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if string(dst.files["ok.txt"]) != "bien" {
		t.Fatal("el nombre bueno debe copiarse")
	}
	for path := range dst.files {
		if path != "ok.txt" {
			t.Errorf("no debió crearse %q", path)
		}
	}
	if len(p.Warnings) != 7 {
		t.Errorf("cada nombre hostil debe avisarse: %d avisos: %v", len(p.Warnings), p.Warnings)
	}
}

func TestUnreadableSourceSubdirNeverCausesDeletions(t *testing.T) {
	src, dst := newMem(), newMem()
	sub := src.addDir("", "protegido")
	src.addFile(sub, "inalcanzable.txt", "x", t0)
	src.failRead["protegido"] = errors.New("permiso denegado")
	src.addFile("", "normal.txt", "n", t0)

	dsub := dst.addDir("", "protegido")
	dst.addFile(dsub, "historico.txt", "importante", t0)
	dst.addFile("", "sobra.txt", "s", t0)

	p, res := run(t, src, dst, Options{})
	if res.Failed() {
		t.Fatal(res.Errors)
	}
	if _, ok := dst.files["protegido/historico.txt"]; !ok {
		t.Fatal("un directorio del origen ilegible NO debe provocar borrados dentro del destino")
	}
	if _, ok := dst.files["sobra.txt"]; ok {
		t.Error("el resto sí se sincroniza normalmente")
	}
	if len(p.Warnings) == 0 || !strings.Contains(p.Warnings[0], "protegido") {
		t.Errorf("debe avisar: %v", p.Warnings)
	}
}

func TestUnreadableSourceRootAborts(t *testing.T) {
	src, dst := newMem(), newMem()
	src.failRead[""] = errors.New("permiso denegado")
	dst.addFile("", "importante.txt", "x", t0)
	if _, err := BuildPlan(context.Background(), src, dst, Options{}); err == nil {
		t.Fatal("un origen ilegible debe abortar el plan")
	}
}

func TestFailedCopyKeepsOldFileAndLeavesNoTemp(t *testing.T) {
	src, dst := newMem(), newMem()
	src.addFile("", "grande.bin", strings.Repeat("N", 1000), t0)
	src.cutAfter["grande.bin"] = 300 // la conexión se corta a mitad
	dst.addFile("", "grande.bin", "versión anterior", t0.Add(-time.Hour))
	src.addFile("", "otro.txt", "ok", t0)

	_, res := run(t, src, dst, Options{})
	if !res.Failed() {
		t.Fatal("debe informar el error")
	}
	if string(dst.files["grande.bin"]) != "versión anterior" {
		t.Fatalf("la copia fallida no debe pisar el archivo anterior: %q", dst.files["grande.bin"])
	}
	for p := range dst.files {
		if strings.Contains(p, ".selene-") {
			t.Errorf("quedó un temporal: %s", p)
		}
	}
	if string(dst.files["otro.txt"]) != "ok" {
		t.Error("un error en un archivo no debe detener los demás")
	}
}

func TestSourceChangedDuringCopyIsRejected(t *testing.T) {
	src, dst := newMem(), newMem()
	src.addFile("", "f.txt", "12345", t0)
	p, err := BuildPlan(context.Background(), src, dst, Options{})
	if err != nil {
		t.Fatal(err)
	}
	src.files["f.txt"] = []byte("123456789") // cambió después del plan
	res := Execute(context.Background(), p, src, dst, nil)
	if !res.Failed() || !strings.Contains(res.Errors[0], "cambió durante la copia") {
		t.Fatalf("errores: %v", res.Errors)
	}
	if _, ok := dst.files["f.txt"]; ok {
		t.Error("no debe quedar el archivo inconsistente")
	}
	for p := range dst.files {
		if strings.Contains(p, ".selene-") {
			t.Errorf("quedó un temporal: %s", p)
		}
	}
}

func TestCancel(t *testing.T) {
	src, dst := newMem(), newMem()
	for i := 0; i < 20; i++ {
		src.addFile("", "f"+string(rune('a'+i)), "x", t0)
	}
	p, _ := BuildPlan(context.Background(), src, dst, Options{})
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	res := Execute(ctx, p, src, dst, func(pr Progress) {
		n++
		if pr.Done == 3 {
			cancel()
		}
	})
	if !res.Cancelled || res.Done.Copy >= 20 || res.Done.Copy < 3 {
		t.Fatalf("cancelación: %+v", res)
	}
	for path := range dst.files {
		if strings.Contains(path, ".selene-") {
			t.Errorf("quedó un temporal tras cancelar: %s", path)
		}
	}
}

func TestProgressReported(t *testing.T) {
	src, dst := newMem(), newMem()
	src.addFile("", "a", "aaaa", t0)
	src.addFile("", "b", "bb", t0)
	p, _ := BuildPlan(context.Background(), src, dst, Options{})
	var last Progress
	Execute(context.Background(), p, src, dst, func(pr Progress) { last = pr })
	if last.Done != 2 || last.Total != 2 || last.Bytes != 6 || last.TotalBytes != 6 {
		t.Fatalf("%+v", last)
	}
}

func TestWinNameOK(t *testing.T) {
	for n, ok := range map[string]bool{
		"a.txt": true, "ñ": true, "con.txt": false, "COM9": false, "com10": true, "lpt1.x": false,
		"a:b": false, "a|b": false, "z ": false, "z.": false, strings.Repeat("x", 256): false, "..x": true,
	} {
		if got := winNameOK(n) == nil; got != ok {
			t.Errorf("%q: válido=%v, esperaba %v", n, got, ok)
		}
	}
}

func TestProgressWithinLargeFile(t *testing.T) {
	src, dst := newMem(), newMem()
	src.addFile("", "grande.bin", strings.Repeat("x", 5<<20), t0)
	p, _ := BuildPlan(context.Background(), src, dst, Options{})
	var mid []int64
	var final Progress
	Execute(context.Background(), p, src, dst, func(pr Progress) {
		final = pr
		if pr.Bytes > 0 && pr.Bytes < pr.TotalBytes {
			mid = append(mid, pr.Bytes)
		}
	})
	if len(mid) < 3 {
		t.Fatalf("debe informar avance dentro del archivo, solo %d actualizaciones intermedias", len(mid))
	}
	for i := 1; i < len(mid); i++ {
		if mid[i] < mid[i-1] {
			t.Fatalf("el avance no debe retroceder: %v", mid)
		}
	}
	if final.Bytes != final.TotalBytes {
		t.Fatalf("al final debe coincidir: %+v", final)
	}
}

func TestProgressBytesRolledBackOnFailure(t *testing.T) {
	src, dst := newMem(), newMem()
	src.addFile("", "roto.bin", strings.Repeat("y", 3<<20), t0)
	src.cutAfter["roto.bin"] = 2 << 20
	p, _ := BuildPlan(context.Background(), src, dst, Options{})
	var last Progress
	Execute(context.Background(), p, src, dst, func(pr Progress) { last = pr })
	if last.Bytes != 0 {
		t.Fatalf("lo de una copia fallida se descartó y no debe contarse: %d", last.Bytes)
	}
}

// ---- zip ----

func readZip(t *testing.T, b []byte) map[string]*zip.File {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatalf("zip inválido: %v", err)
	}
	out := map[string]*zip.File{}
	for _, f := range zr.File {
		out[f.Name] = f
	}
	return out
}

func zipBody(t *testing.T, f *zip.File) string {
	t.Helper()
	r, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	b, _ := io.ReadAll(r)
	return string(b)
}

func TestZipTreeBasic(t *testing.T) {
	m := newMem()
	m.addFile("", "a.txt", "hola", t0)
	sub := m.addDir("", "sub")
	m.addFile(sub, "b.txt", strings.Repeat("bbbb", 1000), t0)
	m.addDir("", "vacio")
	var buf bytes.Buffer
	info, err := WriteZip(context.Background(), m, "proyecto", &buf, DefaultZipLimits(0))
	if err != nil {
		t.Fatal(err)
	}
	z := readZip(t, buf.Bytes())
	for _, want := range []string{"proyecto/", "proyecto/a.txt", "proyecto/sub/", "proyecto/sub/b.txt", "proyecto/vacio/"} {
		if z[want] == nil {
			t.Errorf("falta %q: %v", want, keysOf(z))
		}
	}
	if zipBody(t, z["proyecto/a.txt"]) != "hola" || len(zipBody(t, z["proyecto/sub/b.txt"])) != 4000 {
		t.Error("contenido incorrecto")
	}
	if info.Files != 2 || info.Dirs != 2 || info.Bytes != 4004 {
		t.Errorf("%+v", info)
	}
	if z["proyecto/sub/b.txt"].Method != zip.Deflate {
		t.Error("los archivos se comprimen")
	}
	if z["proyecto/sub/"].Mode()&0o100 == 0 {
		t.Error("los directorios deben ser recorribles al extraer")
	}
	for n := range z {
		if strings.Contains(n, "..") || strings.HasPrefix(n, "/") {
			t.Errorf("nombre peligroso en el zip: %q", n)
		}
	}
	if z["proyecto/"+notesName] != nil {
		t.Error("sin omitidos no debe haber archivo de avisos")
	}
}

func keysOf(m map[string]*zip.File) []string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	sort.Strings(k)
	return k
}

func TestZipTreeDropsHostileNamesAndSymlinksAndListsThem(t *testing.T) {
	m := newMem()
	m.addFile("", "ok.txt", "bien", t0)
	for _, bad := range []string{"../escape.txt", "a/b.txt", "..", "", "nul\x00x"} {
		m.dirs[""] = append(m.dirs[""], Entry{Name: bad, Size: 1, Mode: 0o644, ModTime: t0})
		m.files[bad] = []byte("x")
	}
	m.dirs[""] = append(m.dirs[""], Entry{Name: "enlace", Symlink: true, Mode: fs.ModeSymlink | 0o777})
	m.dirs[""] = append(m.dirs[""], Entry{Name: "socket", Special: true, Mode: fs.ModeSocket})
	var buf bytes.Buffer
	info, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(0))
	if err != nil {
		t.Fatal(err)
	}
	z := readZip(t, buf.Bytes())
	for n := range z {
		if n != "d/" && n != "d/ok.txt" && n != "d/"+notesName {
			t.Errorf("no debió incluirse %q", n)
		}
	}
	if info.NSkipped != 7 {
		t.Errorf("omitidos: %d %v", info.NSkipped, info.Skipped)
	}
	notes := zipBody(t, z["d/"+notesName])
	for _, want := range []string{"enlace simbólico", "archivo especial", "nombre descartado", "7 elemento"} {
		if !strings.Contains(notes, want) {
			t.Errorf("el aviso debe mencionar %q:\n%s", want, notes)
		}
	}
}

func TestZipTreeUnreadableThingsAreNotedNotFatal(t *testing.T) {
	m := newMem()
	m.addFile("", "ok.txt", "bien", t0)
	m.addFile("", "secreto.txt", "x", t0)
	m.failOpen["secreto.txt"] = errors.New("permiso denegado")
	p := m.addDir("", "cerrado")
	m.addFile(p, "dentro.txt", "x", t0)
	m.failRead["cerrado"] = errors.New("permiso denegado")
	var buf bytes.Buffer
	info, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(0))
	if err != nil {
		t.Fatalf("un archivo ilegible no debe abortar: %v", err)
	}
	z := readZip(t, buf.Bytes())
	if z["d/ok.txt"] == nil || z["d/secreto.txt"] != nil {
		t.Errorf("entradas: %v", keysOf(z))
	}
	notes := zipBody(t, z["d/"+notesName])
	if !strings.Contains(notes, "secreto.txt") || !strings.Contains(notes, "cerrado") {
		t.Errorf("deben quedar listados:\n%s", notes)
	}
	if info.Files != 1 {
		t.Errorf("un archivo no abierto no cuenta como incluido: %+v", info)
	}
}

func TestZipTreeLimits(t *testing.T) {
	m := newMem()
	m.addFile("", "a", strings.Repeat("x", 600), t0)
	m.addFile("", "b", strings.Repeat("x", 600), t0)
	_, err := Measure(context.Background(), m, DefaultZipLimits(1000))
	var big *ZipTooLargeError
	if !errors.As(err, &big) || big.Limit != 1000 || big.Bytes < 1000 {
		t.Fatalf("tamaño: %v", err)
	}
	var buf bytes.Buffer
	if _, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(1000)); !errors.As(err, &big) {
		t.Fatalf("WriteZip también debe respetar el límite: %v", err)
	}
	if _, err := Measure(context.Background(), m, DefaultZipLimits(0)); err != nil {
		t.Fatalf("0 = sin límite: %v", err)
	}

	many := newMem()
	for i := 0; i < 50; i++ {
		many.addFile("", fmt.Sprintf("f%02d", i), "x", t0)
	}
	var tm *ZipTooManyError
	if _, err := Measure(context.Background(), many, ZipLimits{MaxEntries: 20, MaxDepth: 64}); !errors.As(err, &tm) {
		t.Fatalf("cantidad: %v", err)
	}
}

func TestZipTreeDepthBombIsCutNotFollowed(t *testing.T) {
	// Un cliente hostil puede inventar directorios anidados sin fin.
	m := newMem()
	cur := ""
	for i := 0; i < 80; i++ {
		cur = m.addDir(cur, "d")
	}
	m.addFile(cur, "hondo.txt", "x", t0)
	var buf bytes.Buffer
	info, err := WriteZip(context.Background(), m, "d", &buf, ZipLimits{MaxEntries: 1000, MaxDepth: 10})
	if err != nil {
		t.Fatal(err)
	}
	if info.NSkipped == 0 || !strings.Contains(strings.Join(info.Skipped, "|"), "demasiado profundo") {
		t.Errorf("debe cortar y avisar: %+v", info)
	}
	for n := range readZip(t, buf.Bytes()) {
		if strings.Contains(n, "hondo.txt") {
			t.Error("no debe llegar al fondo")
		}
	}
}

func TestZipTreeFileSizeIsCappedAtDeclared(t *testing.T) {
	m := newMem()
	m.addFile("", "crece.txt", "12345", t0)
	m.files["crece.txt"] = []byte("123456789012345678901234567890") // creció después del listado
	var buf bytes.Buffer
	if _, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(0)); err != nil {
		t.Fatal(err)
	}
	if got := zipBody(t, readZip(t, buf.Bytes())["d/crece.txt"]); got != "12345" {
		t.Fatalf("debe cortar en lo declarado: %q", got)
	}

	m2 := newMem()
	m2.addFile("", "encoge.txt", "12345678", t0)
	m2.files["encoge.txt"] = []byte("123") // se achicó
	buf.Reset()
	info, err := WriteZip(context.Background(), m2, "d", &buf, DefaultZipLimits(0))
	if err != nil {
		t.Fatal(err)
	}
	z := readZip(t, buf.Bytes())
	if !strings.Contains(zipBody(t, z["d/"+notesName]), "cambió mientras se descargaba") || info.NSkipped != 1 {
		t.Errorf("debe avisar que cambió: %+v", info)
	}
}

func TestZipTreeMidFileReadErrorAborts(t *testing.T) {
	m := newMem()
	m.addFile("", "roto.bin", strings.Repeat("y", 3<<20), t0)
	m.cutAfter["roto.bin"] = 1 << 20
	var buf bytes.Buffer
	_, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(0))
	if err == nil || !strings.Contains(err.Error(), "roto.bin") {
		t.Fatalf("un error a mitad de archivo debe abortar y nombrar el archivo: %v", err)
	}
	if _, zerr := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len())); zerr == nil {
		t.Error("el zip incompleto no debe poder leerse como válido")
	}
}

func TestZipTreeCancel(t *testing.T) {
	m := newMem()
	for i := 0; i < 30; i++ {
		m.addFile("", fmt.Sprintf("f%02d", i), "x", t0)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var buf bytes.Buffer
	if _, err := WriteZip(ctx, m, "d", &buf, DefaultZipLimits(0)); err == nil {
		t.Fatal("con el contexto cancelado debe cortar")
	}
}

func TestZipName(t *testing.T) {
	for in, want := range map[string][2]string{
		"/home/pi/proyecto": {"proyecto", "proyecto.zip"},
		"/home/pi/a b/":     {"a b", "a b.zip"},
		"/":                 {"directorio", "directorio.zip"},
	} {
		if f, z := ZipName(in); f != want[0] || z != want[1] {
			t.Errorf("%q: %q %q", in, f, z)
		}
	}
}

func TestPortableNameRules(t *testing.T) {
	for in, want := range map[string]string{
		"normal.txt":              "normal.txt",
		"ñandú áéí.txt":           "ñandú áéí.txt",
		`..\..\evil.exe`:          ".._.._evil.exe",
		`x\y`:                     "x_y",
		"C:evil.txt":              "C_evil.txt",
		"reporte: final.txt":      "reporte_ final.txt",
		"2024-01-01T10:00:00.log": "2024-01-01T10_00_00.log",
		"CON":                     "_CON",
		"nul.txt":                 "_nul.txt",
		"COM1.log":                "_COM1.log",
		"termina.":                "termina_",
		"espacio ":                "espacio_",
		"a<b>c|d?e*f\"g":          "a_b_c_d_e_f_g",
		"tab\there":               "tab_here",
	} {
		got := portableName(in)
		if got != want {
			t.Errorf("%q -> %q, esperaba %q", in, got, want)
		}
		if winNameOK(got) != nil {
			t.Errorf("%q -> %q sigue siendo inválido en Windows", in, got)
		}
	}
	if len(portableName(strings.Repeat("x", 300)+":")) > 255 {
		t.Error("debe acortar nombres largos")
	}
}

func TestUniqueNameIsCaseInsensitive(t *testing.T) {
	used := map[string]bool{}
	got := []string{uniqueName("a.txt", used), uniqueName("A.TXT", used), uniqueName("a.txt", used), uniqueName("b", used), uniqueName("B", used)}
	want := []string{"a.txt", "A~2.TXT", "a~3.txt", "b", "B~2"}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %q, esperaba %q", i, got[i], want[i])
		}
	}
}

func TestZipTreeIsSafeToExtractOnWindows(t *testing.T) {
	// Un cliente comprometido arma nombres válidos en Linux pero peligrosos al extraer en Windows.
	m := newMem()
	m.addFile("", `..\..\evil.exe`, "malo", t0)
	m.addFile("", "C:autorun.inf", "malo", t0)
	m.addFile("", "reporte: final.txt", "legítimo", t0)
	m.addFile("", "CON", "dispositivo", t0)
	m.addFile("", "Foo.txt", "1", t0)
	m.addFile("", "foo.txt", "2", t0) // en Windows chocaría con Foo.txt
	m.addFile("", "a_b.txt", "3", t0)
	m.addFile("", "a:b.txt", "4", t0) // se vuelve a_b.txt: choca con el real
	d := m.addDir("", `dir\con\barra`)
	m.addFile(d, `..\x`, "dentro", t0)
	var buf bytes.Buffer
	info, err := WriteZip(context.Background(), m, "d", &buf, DefaultZipLimits(0))
	if err != nil {
		t.Fatal(err)
	}
	z := readZip(t, buf.Bytes())
	seen := map[string]bool{}
	for n, f := range z {
		if strings.ContainsAny(n, `\:*?"<>|`) {
			t.Errorf("nombre no portable en el zip: %q", n)
		}
		for _, comp := range strings.Split(strings.TrimSuffix(n, "/"), "/") {
			if comp == ".." || comp == "." {
				t.Errorf("componente peligroso en %q", n)
			}
		}
		if strings.HasPrefix(n, "/") {
			t.Errorf("ruta absoluta: %q", n)
		}
		k := strings.ToLower(n)
		if seen[k] {
			t.Errorf("dos entradas chocarían en Windows (sin distinguir mayúsculas): %q", n)
		}
		seen[k] = true
		_ = f
	}
	// el contenido legítimo llegó, con nombre seguro
	if b := zipBody(t, z["d/reporte_ final.txt"]); b != "legítimo" {
		t.Errorf("reporte: %q", b)
	}
	if info.NRenamed < 6 {
		t.Errorf("deben anotarse los renombrados: %d %v", info.NRenamed, info.Renamed)
	}
	notes := zipBody(t, z["d/"+notesName])
	if !strings.Contains(notes, "cambió") || !strings.Contains(notes, `..\..\evil.exe`) {
		t.Errorf("los renombrados deben listarse con su nombre original:\n%s", notes)
	}
	// todo el contenido se conserva: 9 archivos (8 + el de dentro de la carpeta) más el aviso
	files := 0
	for n := range z {
		if !strings.HasSuffix(n, "/") && n != "d/"+notesName {
			files++
		}
	}
	if files != 9 {
		t.Errorf("no debe perderse ningún archivo: %d en %v", files, keysOf(z))
	}
}

func TestMeasureDoesNotRenameAnything(t *testing.T) {
	m := newMem()
	m.addFile("", "a:b", "x", t0)
	info, err := Measure(context.Background(), m, DefaultZipLimits(0))
	if err != nil || info.NRenamed != 0 || info.Files != 1 {
		t.Fatalf("%+v %v", info, err)
	}
}
