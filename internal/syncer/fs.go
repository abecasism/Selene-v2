// Package syncer sincroniza un directorio origen con uno destino: lo nuevo o
// actualizado se copia, y lo que no existe en el origen se borra del destino.
//
// El motor no depende de rsync ni de ningún programa en el cliente: trabaja
// sobre una abstracción FS con implementaciones para SFTP (los clientes) y
// para un directorio local confinado con os.Root (la carpeta compartida con
// el host). Todo se planifica primero (Plan) y se ejecuta después (Execute).
package syncer

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
)

// Entry describe un elemento sin seguir enlaces simbólicos.
type Entry struct {
	Name    string
	IsDir   bool
	Symlink bool
	Special bool // dispositivo, socket, tubería...
	Size    int64
	ModTime time.Time
	Mode    fs.FileMode
}

// FS es un árbol de archivos. Todas las rutas son relativas a su raíz, con
// barras "/", y "" designa la raíz. Una implementación jamás debe permitir
// salir de su raíz.
type FS interface {
	Label() string
	ReadDir(rel string) ([]Entry, error) // no sigue enlaces
	Open(rel string) (io.ReadCloser, error)
	Create(rel string) (io.WriteCloser, error) // exclusivo: falla si existe
	Mkdir(rel string) error
	Remove(rel string) error            // archivo, enlace o directorio vacío
	Rename(oldRel, newRel string) error // reemplaza el destino si existe
	SetMeta(rel string, mtime time.Time, mode fs.FileMode) error
	CaseInsensitive() bool
	CheckName(name string) error // ¿se puede crear este nombre aquí?
	KeepsMode() bool             // ¿los permisos Unix tienen sentido aquí?
}

// validName rechaza nombres que un origen hostil podría usar para escapar de
// su directorio: son comprobaciones que no dependen del destino.
func validName(n string) error {
	switch {
	case n == "" || n == "." || n == "..":
		return errors.New("nombre reservado")
	case strings.ContainsAny(n, "/\x00"):
		return errors.New("contiene '/' o un byte nulo")
	}
	return nil
}

func join(rel, name string) string {
	if rel == "" {
		return name
	}
	return rel + "/" + name
}

func toEntry(fi fs.FileInfo) Entry {
	m := fi.Mode()
	return Entry{
		Name: fi.Name(), IsDir: m.IsDir(), Symlink: m&fs.ModeSymlink != 0,
		Special: !m.IsRegular() && !m.IsDir() && m&fs.ModeSymlink == 0,
		Size:    fi.Size(), ModTime: fi.ModTime(), Mode: m,
	}
}

// ---- local (la carpeta compartida con el host) ----

// LocalFS es un directorio confinado con os.Root: ni "..", ni enlaces que
// apunten fuera de la raíz pueden sacar a una operación de ella.
type LocalFS struct {
	root   *os.Root
	label  string
	strict bool // aplicar las reglas de nombres de Windows (el host puede serlo)
}

// OpenLocal abre dir como raíz. strictNames impone nombres válidos en Windows
// y sin distinguir mayúsculas.
func OpenLocal(dir, label string, strictNames bool) (*LocalFS, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &LocalFS{root: r, label: label, strict: strictNames}, nil
}

// NewLocal envuelve un os.Root ya abierto (por ejemplo, un subdirectorio de la
// carpeta compartida abierto con Root.OpenRoot, que no puede salir de ella).
func NewLocal(root *os.Root, label string, strictNames bool) *LocalFS {
	return &LocalFS{root: root, label: label, strict: strictNames}
}

func (l *LocalFS) Close() error  { return l.root.Close() }
func (l *LocalFS) Label() string { return l.label }

func clean(rel string) string {
	if rel == "" {
		return "."
	}
	return rel
}

func (l *LocalFS) ReadDir(rel string) ([]Entry, error) {
	des, err := fs.ReadDir(l.root.FS(), clean(rel))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(des))
	for _, d := range des {
		fi, err := d.Info()
		if err != nil {
			continue // desapareció entre el listado y el stat
		}
		out = append(out, toEntry(fi))
	}
	return out, nil
}

func (l *LocalFS) Open(rel string) (io.ReadCloser, error) { return l.root.Open(rel) }

func (l *LocalFS) Create(rel string) (io.WriteCloser, error) {
	return l.root.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
}

func (l *LocalFS) Mkdir(rel string) error  { return l.root.Mkdir(rel, 0o755) }
func (l *LocalFS) Remove(rel string) error { return l.root.Remove(rel) }

func (l *LocalFS) Rename(oldRel, newRel string) error { return l.root.Rename(oldRel, newRel) }

func (l *LocalFS) SetMeta(rel string, mtime time.Time, mode fs.FileMode) error {
	if mode != 0 {
		if err := l.root.Chmod(rel, mode); err != nil {
			return err
		}
	}
	return l.root.Chtimes(rel, time.Time{}, mtime)
}

func (l *LocalFS) CaseInsensitive() bool { return l.strict }
func (l *LocalFS) KeepsMode() bool       { return !l.strict }

func (l *LocalFS) CheckName(name string) error {
	if !l.strict {
		return validName(name)
	}
	return winNameOK(name)
}

var winReserved = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true}

// winNameOK comprueba que el nombre sea válido en un host Windows. Un cliente
// Linux puede crear nombres que Windows interpretaría de otra forma (con "\"
// como separador, "CON", "a." ...): se descartan en vez de arriesgar escrituras
// en rutas inesperadas del host.
func winNameOK(n string) error {
	if err := validName(n); err != nil {
		return err
	}
	if len(n) > 255 {
		return errors.New("demasiado largo")
	}
	for _, c := range n {
		if c < 0x20 || strings.ContainsRune(`<>:"\|?*`, c) {
			return fmt.Errorf("carácter %q no permitido en Windows", c)
		}
	}
	if strings.HasSuffix(n, " ") || strings.HasSuffix(n, ".") {
		return errors.New("termina en espacio o punto (Windows lo altera)")
	}
	base := strings.ToLower(n)
	if i := strings.IndexByte(base, '.'); i >= 0 {
		base = base[:i]
	}
	if winReserved[base] || (len(base) == 4 && (strings.HasPrefix(base, "com") || strings.HasPrefix(base, "lpt")) && base[3] >= '1' && base[3] <= '9') {
		return errors.New("nombre de dispositivo reservado en Windows")
	}
	return nil
}

// ---- SFTP (los clientes) ----

// SFTPFS es un directorio de un cliente accesible por SFTP.
type SFTPFS struct {
	cl    *sftp.Client
	root  string
	label string
}

func NewSFTP(cl *sftp.Client, root, label string) *SFTPFS {
	return &SFTPFS{cl: cl, root: path.Clean(root), label: label}
}

func (s *SFTPFS) abs(rel string) string {
	if rel == "" {
		return s.root
	}
	return s.root + "/" + rel
}

func (s *SFTPFS) Label() string { return s.label }

func (s *SFTPFS) ReadDir(rel string) ([]Entry, error) {
	fis, err := s.cl.ReadDir(s.abs(rel))
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(fis))
	for _, fi := range fis {
		out = append(out, toEntry(fi))
	}
	return out, nil
}

func (s *SFTPFS) Open(rel string) (io.ReadCloser, error) { return s.cl.Open(s.abs(rel)) }

func (s *SFTPFS) Create(rel string) (io.WriteCloser, error) {
	return s.cl.OpenFile(s.abs(rel), os.O_WRONLY|os.O_CREATE|os.O_EXCL)
}

func (s *SFTPFS) Mkdir(rel string) error  { return s.cl.Mkdir(s.abs(rel)) }
func (s *SFTPFS) Remove(rel string) error { return s.cl.Remove(s.abs(rel)) }

func (s *SFTPFS) Rename(oldRel, newRel string) error {
	if err := s.cl.PosixRename(s.abs(oldRel), s.abs(newRel)); err == nil {
		return nil
	}
	// Servidores sin posix-rename: no reemplazan un destino existente.
	_ = s.cl.Remove(s.abs(newRel))
	return s.cl.Rename(s.abs(oldRel), s.abs(newRel))
}

func (s *SFTPFS) SetMeta(rel string, mtime time.Time, mode fs.FileMode) error {
	if mode != 0 {
		if err := s.cl.Chmod(s.abs(rel), mode); err != nil {
			return err
		}
	}
	return s.cl.Chtimes(s.abs(rel), mtime, mtime)
}

func (s *SFTPFS) CaseInsensitive() bool    { return false }
func (s *SFTPFS) KeepsMode() bool          { return true }
func (s *SFTPFS) CheckName(n string) error { return validName(n) }
