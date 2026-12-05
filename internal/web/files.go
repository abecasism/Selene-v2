package web

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"

	"selene/internal/store"
	"selene/internal/syncer"
)

const maxEntries = 5000

type crumb struct{ Name, Path string }

type fileEntry struct {
	Name, Path string
	IsDir      bool
	IsLink     bool
	Size       int64
	Mod        time.Time
	Mode       string
}

type filesPage struct {
	base
	Client      store.Client
	User        string
	Path        string
	Parent      string
	Crumbs      []crumb
	Entries     []fileEntry
	Truncated   bool
	MaxUploadMB int
}

func filesURL(clientID int64, dir string) string {
	return "/clients/" + strconv.FormatInt(clientID, 10) + "/files?" + url.Values{"path": {dir}}.Encode()
}

// cleanRemote normaliza una ruta remota; vacía o relativa cae en def.
func cleanRemote(p, def string) string {
	if p == "" || strings.ContainsRune(p, 0) || !strings.HasPrefix(p, "/") {
		return def
	}
	return path.Clean(p)
}

// safeName valida un nombre de archivo o directorio: un único componente.
func safeName(n string) (string, error) {
	n = strings.TrimSpace(n)
	if n == "" || n == "." || n == ".." || strings.ContainsAny(n, "/\\\x00") || len(n) > 255 {
		return "", errors.New("nombre inválido (sin barras ni caracteres de control)")
	}
	return n, nil
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	cl, err := conn.SFTP()
	if err != nil {
		s.fail(w, r, 502, "El cliente no ofrece SFTP: "+err.Error())
		return
	}
	defer cl.Close()
	home, err := cl.Getwd()
	if err != nil {
		home = "/"
	}
	dir := cleanRemote(r.URL.Query().Get("path"), home)
	infos, err := cl.ReadDir(dir)
	p := filesPage{base: s.base(r, w, "Archivos de "+c.IP, "clients"), Client: c, User: conn.User, Path: dir,
		MaxUploadMB: s.cfg.Web.MaxUploadMB}
	if err != nil {
		p.Flash, p.FlashKind = "No se pudo leer "+dir+": "+err.Error(), "err"
	}
	if dir != "/" {
		p.Parent = path.Dir(dir)
	}
	acc := ""
	p.Crumbs = append(p.Crumbs, crumb{"/", "/"})
	for _, part := range strings.Split(strings.Trim(dir, "/"), "/") {
		if part == "" {
			continue
		}
		acc += "/" + part
		p.Crumbs = append(p.Crumbs, crumb{part, acc})
	}
	if len(infos) > maxEntries {
		infos, p.Truncated = infos[:maxEntries], true
	}
	for _, fi := range infos {
		e := fileEntry{Name: fi.Name(), Path: path.Join(dir, fi.Name()), Size: fi.Size(), Mod: fi.ModTime(), Mode: fi.Mode().String()}
		e.IsDir = fi.IsDir()
		if fi.Mode()&fs.ModeSymlink != 0 {
			e.IsLink = true
			if st, err := cl.Stat(e.Path); err == nil {
				e.IsDir = st.IsDir() // un enlace a directorio se navega como directorio
			}
		}
		p.Entries = append(p.Entries, e)
	}
	sort.SliceStable(p.Entries, func(i, j int) bool {
		a, b := p.Entries[i], p.Entries[j]
		if a.IsDir != b.IsDir {
			return a.IsDir
		}
		return strings.ToLower(a.Name) < strings.ToLower(b.Name)
	})
	s.render(w, "files", p)
}

func (s *Server) fileDownload(w http.ResponseWriter, r *http.Request) {
	_, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	cl, err := conn.SFTP()
	if err != nil {
		s.fail(w, r, 502, err.Error())
		return
	}
	defer cl.Close()
	p := cleanRemote(r.URL.Query().Get("path"), "")
	if p == "" || p == "/" {
		s.fail(w, r, 400, "ruta inválida")
		return
	}
	f, err := cl.Open(p)
	if err != nil {
		s.fail(w, r, 404, "No se pudo abrir el archivo: "+err.Error())
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		s.fail(w, r, 400, "No es un archivo descargable")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": path.Base(p)}))
	h.Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	h.Set("X-Content-Type-Options", "nosniff")
	conn.Touch()
	if _, err := io.Copy(w, f); err != nil {
		s.log.Warn("descarga interrumpida", "path", p, "err", err)
	}
}

// maxUploadFiles acota cuántos archivos acepta una sola subida.
var maxUploadFiles = 20000

// upResult es el resultado de subir un archivo.
type upResult struct {
	name   string
	status string // ok | exists | error
	msg    string // mensaje listo para mostrar si es el único archivo
	err    string // causa breve, para el resumen
	bytes  int64
}

// validComponent comprueba un componente de ruta enviado por el navegador. A
// diferencia de safeName no recorta espacios: «a » y «a» son nombres distintos.
func validComponent(p string) bool {
	return p != "" && p != "." && p != ".." && len(p) <= 255 && !strings.ContainsAny(p, "/\\\x00")
}

// rawFileName devuelve el nombre de archivo tal como lo envió el navegador.
// Part.FileName() de la biblioteca estándar le aplica filepath.Base («a/b/c.txt»
// pasa a «c.txt»), lo que es una buena defensa para un solo archivo pero borra
// la estructura al subir un directorio: aquí se necesita la ruta relativa
// completa para validarla componente por componente.
func rawFileName(p *multipart.Part) string {
	_, params, err := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
	if err != nil {
		return ""
	}
	return params["filename"]
}

// relParts divide el nombre de archivo de una parte multipart en componentes.
// Al subir un directorio el navegador envía la ruta relativa («proyecto/src/a.go»).
// Cualquier componente vacío, «.» o «..» invalida el nombre entero: un nombre
// así es hostil o está roto, y no se intenta «arreglarlo» adivinando.
func relParts(filename string) ([]string, error) {
	n := strings.ReplaceAll(filename, "\\", "/")
	if n == "" || len(n) > 4000 || strings.ContainsRune(n, 0) {
		return nil, errors.New("nombre inválido")
	}
	parts := strings.Split(n, "/")
	for _, p := range parts {
		if !validComponent(p) {
			return nil, fmt.Errorf("nombre inválido «%s» (sin «..», rutas absolutas ni componentes vacíos)", filename)
		}
	}
	return parts, nil
}

// fileUpload recibe un multipart con uno o varios archivos (también un
// directorio completo) y los escribe directamente en el cliente, sin
// bufferizarlos. El token CSRF debe ser la primera parte del formulario: se
// valida antes de leer ningún archivo. Un archivo que falla no detiene a los demás.
func (s *Server) fileUpload(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	limit := int64(s.cfg.Web.MaxUploadMB) << 20
	r.Body = http.MaxBytesReader(w, r.Body, limit+(1<<20))
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})

	mr, err := r.MultipartReader()
	if err != nil {
		http.Error(w, "se esperaba un formulario multipart", http.StatusBadRequest)
		return
	}
	token := sessionOf(r).CSRF
	var csrfOK, overwrite bool
	dir, interrupted := "", ""
	var results []upResult
	var cl *sftp.Client
	made := map[string]bool{}
	small := func(p io.Reader) string { b, _ := io.ReadAll(io.LimitReader(p, 4096)); return string(b) }
	done := func() {
		kind, msg := summarize(results, interrupted)
		flash(w, kind, msg)
		http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
	}
	defer func() {
		if cl != nil {
			cl.Close()
		}
	}()

loop:
	for {
		part, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			interrupted = "La subida se interrumpió o superó el máximo de " + strconv.Itoa(s.cfg.Web.MaxUploadMB) + " MiB (" + err.Error() + ")."
			break
		}
		switch part.FormName() {
		case "csrf":
			csrfOK = subtle.ConstantTimeCompare([]byte(small(part)), []byte(token)) == 1
		case "dir":
			dir = cleanRemote(small(part), "")
		case "overwrite":
			overwrite = small(part) == "1"
		case "file":
			if !csrfOK {
				http.Error(w, "solicitud rechazada (CSRF)", http.StatusForbidden)
				return
			}
			if dir == "" {
				flash(w, "err", "Directorio de destino inválido.")
				http.Redirect(w, r, filesURL(c.ID, ""), http.StatusSeeOther)
				return
			}
			if len(results) >= maxUploadFiles {
				interrupted = fmt.Sprintf("Se alcanzó el máximo de %d archivos por subida; sube el resto aparte.", maxUploadFiles)
				break loop
			}
			if cl == nil {
				if cl, err = conn.SFTP(); err != nil {
					flash(w, "err", "El cliente no ofrece SFTP: "+err.Error())
					http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
					return
				}
			}
			res := s.putOne(cl, dir, rawFileName(part), overwrite, part, made)
			results = append(results, res)
			conn.Touch()
			if res.status == "ok" {
				s.log.Info("archivo subido", "client", c.ID, "path", path.Join(dir, res.name), "bytes", res.bytes, "admin", remoteIP(r))
			}
		}
	}
	if len(results) == 0 && interrupted == "" {
		flash(w, "err", "No se recibió ningún archivo.")
		http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
		return
	}
	done()
}

// putOne escribe un archivo (creando sus directorios) y describe el resultado.
func (s *Server) putOne(cl *sftp.Client, dir, filename string, overwrite bool, src io.Reader, made map[string]bool) upResult {
	parts, err := relParts(filename)
	if err != nil {
		return upResult{name: filename, status: "error", msg: err.Error(), err: err.Error()}
	}
	display := strings.Join(parts, "/")
	fail := func(msg, why string) upResult { return upResult{name: display, status: "error", msg: msg, err: why} }
	tdir := path.Join(append([]string{dir}, parts[:len(parts)-1]...)...)
	if len(parts) > 1 && !made[tdir] {
		if err := cl.MkdirAll(tdir); err != nil {
			return fail("No se pudo crear el directorio "+tdir+": "+err.Error(), "no se pudo crear el directorio: "+err.Error())
		}
		made[tdir] = true
	}
	target := path.Join(tdir, parts[len(parts)-1])
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := cl.OpenFile(target, flags)
	if err != nil {
		if _, serr := cl.Stat(target); serr == nil && !overwrite {
			return upResult{name: display, status: "exists", msg: display + " ya existe en el destino (marca «sobrescribir» para reemplazarlo)."}
		}
		return fail("No se pudo crear "+target+": "+err.Error(), err.Error())
	}
	n, err := io.Copy(f, src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = cl.Remove(target) // no dejar un archivo a medias
		return fail("La subida falló y se descartó el archivo parcial: "+err.Error(), err.Error())
	}
	return upResult{name: display, status: "ok", bytes: n, msg: fmt.Sprintf("%s subido (%s).", display, human(n))}
}

// summarize arma el aviso final de una subida. Con un solo archivo conserva el
// mensaje detallado; con varios, un resumen con los primeros errores.
func summarize(rs []upResult, interrupted string) (kind, msg string) {
	if len(rs) == 1 && interrupted == "" {
		if rs[0].status == "ok" {
			return "ok", rs[0].msg
		}
		return "err", rs[0].msg
	}
	var ok, exists, failed int
	var bytes int64
	var errs []string
	for _, r := range rs {
		switch r.status {
		case "ok":
			ok++
			bytes += r.bytes
		case "exists":
			exists++
		default:
			failed++
			if len(errs) < 3 {
				errs = append(errs, r.name+": "+r.err)
			}
		}
	}
	parts := []string{fmt.Sprintf("%d subido(s) (%s)", ok, human(bytes))}
	if exists > 0 {
		parts = append(parts, fmt.Sprintf("%d ya existían y se omitieron (marca «sobrescribir» para reemplazarlos)", exists))
	}
	if failed > 0 {
		e := fmt.Sprintf("%d con error (%s", failed, strings.Join(errs, "; "))
		if failed > len(errs) {
			e += fmt.Sprintf("; y %d más", failed-len(errs))
		}
		parts = append(parts, e+")")
	}
	msg = strings.Join(parts, ", ") + "."
	if interrupted != "" {
		msg += " " + interrupted
	}
	switch {
	case interrupted != "" || failed > 0:
		kind = "warn"
		if ok == 0 {
			kind = "err"
		}
	case exists > 0 && ok == 0:
		kind = "err"
	case exists > 0:
		kind = "warn"
	default:
		kind = "ok"
	}
	if len(msg) > 1200 {
		msg = msg[:1200] + "…"
	}
	return kind, msg
}

// fileZip descarga un directorio completo como zip, en streaming. Antes de
// enviar nada mide el árbol y rechaza si supera el máximo; lo que no se puede
// incluir (enlaces, archivos ilegibles, nombres hostiles) queda listado dentro
// del zip. Si la lectura falla a mitad de un archivo se corta la conexión: un
// zip truncado no debe parecer una descarga correcta.
func (s *Server) fileZip(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	p := cleanRemote(r.URL.Query().Get("path"), "")
	if p == "" || p == "/" {
		s.fail(w, r, 400, "ruta inválida: elige un directorio concreto (no «/»)")
		return
	}
	cl, err := conn.SFTP()
	if err != nil {
		s.fail(w, r, 502, err.Error())
		return
	}
	defer cl.Close()
	st, err := cl.Stat(p)
	if err != nil {
		s.fail(w, r, 404, "No se pudo abrir el directorio: "+err.Error())
		return
	}
	if !st.IsDir() {
		s.fail(w, r, 400, "No es un directorio")
		return
	}
	folder, file := syncer.ZipName(p)
	src := syncer.NewSFTP(cl, p, "zip")
	lim := syncer.DefaultZipLimits(int64(s.cfg.Web.MaxZipMB) << 20)

	info, err := syncer.Measure(r.Context(), src, lim)
	var big *syncer.ZipTooLargeError
	var many *syncer.ZipTooManyError
	switch {
	case errors.As(err, &big):
		s.fail(w, r, http.StatusRequestEntityTooLarge, fmt.Sprintf(
			"«%s» pesa más de %s y el máximo para descargar como zip es %d MiB (web.max_zip_mb). Descarga subdirectorios más chicos, o archivos sueltos.",
			p, human(big.Bytes), s.cfg.Web.MaxZipMB))
		return
	case errors.As(err, &many):
		s.fail(w, r, http.StatusRequestEntityTooLarge, fmt.Sprintf("«%s» tiene más de %d elementos: descarga subdirectorios más chicos.", p, many.Limit))
		return
	case err != nil:
		if r.Context().Err() == nil {
			s.fail(w, r, 502, "No se pudo recorrer el directorio: "+err.Error())
		}
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	h := w.Header()
	h.Set("Content-Type", "application/zip")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file}))
	h.Set("X-Content-Type-Options", "nosniff")
	release := conn.Acquire() // que el reaper no cierre la conexión a mitad
	defer release()
	s.log.Info("zip iniciado", "client", c.ID, "path", p, "archivos", info.Files, "bytes", info.Bytes, "omitidos", info.NSkipped, "admin", remoteIP(r))

	out, err := syncer.WriteZip(r.Context(), src, folder, w, lim)
	if err != nil {
		s.log.Warn("zip interrumpido", "client", c.ID, "path", p, "err", err)
		if r.Context().Err() == nil {
			panic(http.ErrAbortHandler) // ya se enviaron cabeceras: cortar, no cerrar "bien"
		}
		return
	}
	s.log.Info("zip terminado", "client", c.ID, "path", p, "archivos", out.Files, "bytes", out.Bytes, "omitidos", out.NSkipped)
}

func (s *Server) fileMkdir(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	dir := cleanRemote(r.PostFormValue("dir"), "")
	name, err := safeName(r.PostFormValue("name"))
	if dir == "" || err != nil {
		flash(w, "err", "Datos inválidos para crear el directorio.")
		http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
		return
	}
	cl, err := conn.SFTP()
	if err != nil {
		s.fail(w, r, 502, err.Error())
		return
	}
	defer cl.Close()
	if err := cl.Mkdir(path.Join(dir, name)); err != nil {
		flash(w, "err", "No se pudo crear el directorio: "+err.Error())
	} else {
		flash(w, "ok", "Directorio "+name+" creado.")
	}
	http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
}

// fileDelete borra un archivo o un directorio. Un directorio con contenido solo
// se borra si el formulario lo pide (recursive=1), cosa que la página hace con
// un aviso explícito. Los enlaces simbólicos se borran como enlace, nunca se
// siguen: no se puede salir del árbol que se está borrando.
func (s *Server) fileDelete(w http.ResponseWriter, r *http.Request) {
	c, conn, ok := s.needConn(w, r)
	if !ok {
		return
	}
	target := cleanRemote(r.PostFormValue("path"), "")
	dir := cleanRemote(r.PostFormValue("dir"), "")
	if target == "" || target == "/" {
		flash(w, "err", "Ruta inválida.")
		http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
		return
	}
	cl, err := conn.SFTP()
	if err != nil {
		s.fail(w, r, 502, err.Error())
		return
	}
	defer cl.Close()
	st, err := cl.Lstat(target)
	switch {
	case err != nil:
		flash(w, "err", "No se pudo eliminar: "+err.Error())
	case st.IsDir():
		if r.PostFormValue("recursive") == "1" {
			if err := cl.RemoveAll(target); err != nil {
				flash(w, "err", "No se pudo eliminar la carpeta completa: "+err.Error())
			} else {
				s.log.Info("directorio eliminado con su contenido", "client", c.ID, "path", target, "admin", remoteIP(r))
				flash(w, "ok", "Carpeta eliminada con todo su contenido.")
			}
		} else if err := cl.RemoveDirectory(target); err != nil {
			flash(w, "err", "No se pudo eliminar el directorio (¿está vacío?): "+err.Error())
		} else {
			flash(w, "ok", "Directorio eliminado.")
		}
	default:
		if err := cl.Remove(target); err != nil {
			flash(w, "err", "No se pudo eliminar: "+err.Error())
		} else {
			s.log.Info("archivo eliminado", "client", c.ID, "path", target, "admin", remoteIP(r))
			flash(w, "ok", "Archivo eliminado.")
		}
	}
	http.Redirect(w, r, filesURL(c.ID, dir), http.StatusSeeOther)
}
