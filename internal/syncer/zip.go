package syncer

import (
	"archive/zip"
	"compress/flate"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// ZipLimits acota lo que se está dispuesto a empaquetar de un árbol que no es de fiar.
type ZipLimits struct {
	MaxBytes   int64 // suma de los tamaños declarados; 0 = sin límite
	MaxEntries int   // archivos + directorios
	MaxDepth   int
}

// DefaultZipLimits devuelve los topes de cantidad y profundidad habituales.
func DefaultZipLimits(maxBytes int64) ZipLimits {
	return ZipLimits{MaxBytes: maxBytes, MaxEntries: 200_000, MaxDepth: 64}
}

// TreeInfo resume un árbol: lo que entra y lo que se omite (con el motivo).
type TreeInfo struct {
	Files, Dirs int
	Bytes       int64
	Skipped     []string // los primeros avisos
	NSkipped    int      // total de omitidos (puede superar len(Skipped))
	Renamed     []string // nombres cambiados para que sean seguros al extraer en Windows
	NRenamed    int
}

const maxSkippedNotes = 1000

func (t *TreeInfo) skip(format string, a ...any) {
	t.NSkipped++
	if len(t.Skipped) < maxSkippedNotes {
		t.Skipped = append(t.Skipped, fmt.Sprintf(format, a...))
	}
}

func (t *TreeInfo) rename(from, to string) {
	t.NRenamed++
	if len(t.Renamed) < maxSkippedNotes {
		t.Renamed = append(t.Renamed, fmt.Sprintf("«%s» se guardó como «%s»", from, to))
	}
}

// portableName devuelve un nombre que se puede extraer sin sorpresas en Windows.
// Un cliente comprometido puede llamar a un archivo «..\..\x» (válido en Linux)
// y varios extractores de Windows tratan «\» como separador: un zip-slip. Tampoco
// son seguros «C:x» (unidad relativa), «a:b» (flujo alterno de datos), los
// nombres de dispositivo ni los terminados en punto o espacio, que Windows altera.
// Se reemplazan los caracteres problemáticos por «_» en vez de descartar el
// archivo: «reporte: final.txt» es un nombre legítimo y común en Linux.
func portableName(n string) string {
	if winNameOK(n) == nil {
		return n
	}
	var b strings.Builder
	for _, c := range n {
		if c < 0x20 || strings.ContainsRune(`<>:"\|?*`, c) {
			b.WriteRune('_')
			continue
		}
		b.WriteRune(c)
	}
	out := b.String()
	for strings.HasSuffix(out, ".") || strings.HasSuffix(out, " ") {
		out = out[:len(out)-1] + "_"
	}
	if winNameOK(out) != nil { // nombres de dispositivo (CON, NUL.txt...) o demasiado largo
		out = "_" + out
	}
	if len(out) > 255 {
		out = out[:255]
	}
	return out
}

// uniqueName evita colisiones en el mismo directorio, sin distinguir mayúsculas
// (así lo ve Windows al extraer): «a.txt», «A.txt» -> «A~2.txt».
func uniqueName(n string, used map[string]bool) string {
	key := strings.ToLower(n)
	if !used[key] {
		used[key] = true
		return n
	}
	ext := path.Ext(n)
	stem := strings.TrimSuffix(n, ext)
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s~%d%s", stem, i, ext)
		if k := strings.ToLower(cand); !used[k] {
			used[k] = true
			return cand
		}
	}
}

// ZipTooLargeError: el árbol supera el límite de tamaño.
type ZipTooLargeError struct{ Bytes, Limit int64 }

func (e *ZipTooLargeError) Error() string {
	return fmt.Sprintf("el directorio pesa %d bytes y el máximo permitido es %d", e.Bytes, e.Limit)
}

// ZipTooManyError: el árbol supera el límite de elementos.
type ZipTooManyError struct{ Limit int }

func (e *ZipTooManyError) Error() string {
	return fmt.Sprintf("el directorio tiene más de %d elementos", e.Limit)
}

// walker recorre un árbol sin seguir enlaces y entrega cada directorio y archivo.
type walker struct {
	ctx      context.Context
	src      FS
	lim      ZipLimits
	info     TreeInfo
	portable bool // renombrar nombres no portables a Windows (solo al escribir el zip)
	// rel es la ruta en el origen; zrel, la ruta dentro del zip (puede diferir si
	// hubo renombrados).
	dir   func(rel, zrel string, e Entry) error
	file  func(rel, zrel string, e Entry) error
	count int
}

func (w *walker) walk(rel, zrel string, depth int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if depth > w.lim.MaxDepth {
		w.info.skip("«%s»: demasiado profundo (más de %d niveles)", rel, w.lim.MaxDepth)
		return nil
	}
	ents, err := w.src.ReadDir(rel)
	if err != nil {
		w.info.skip("«%s»: no se pudo leer (%v)", showRel(rel), err)
		return nil
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name < ents[j].Name })
	used := map[string]bool{}
	for _, e := range ents {
		if err := validName(e.Name); err != nil {
			w.info.skip("«%s»: nombre descartado %q (%v)", showRel(rel), e.Name, err)
			continue
		}
		child := join(rel, e.Name)
		switch {
		case e.Symlink:
			w.info.skip("«%s»: enlace simbólico (no se incluye)", child)
			continue
		case e.Special:
			w.info.skip("«%s»: archivo especial (no se incluye)", child)
			continue
		}
		w.count++
		if w.lim.MaxEntries > 0 && w.count > w.lim.MaxEntries {
			return &ZipTooManyError{w.lim.MaxEntries}
		}
		zname := e.Name
		if w.portable {
			zname = uniqueName(portableName(e.Name), used)
			if zname != e.Name {
				w.info.rename(child, join(zrel, zname))
			}
		}
		zchild := join(zrel, zname)
		if e.IsDir {
			w.info.Dirs++
			if err := w.dir(child, zchild, e); err != nil {
				return err
			}
			if err := w.walk(child, zchild, depth+1); err != nil {
				return err
			}
			continue
		}
		w.info.Files++
		w.info.Bytes += e.Size
		if w.lim.MaxBytes > 0 && w.info.Bytes > w.lim.MaxBytes {
			return &ZipTooLargeError{Bytes: w.info.Bytes, Limit: w.lim.MaxBytes}
		}
		if err := w.file(child, zchild, e); err != nil {
			return err
		}
	}
	return nil
}

func nop(string, string, Entry) error { return nil }

// Measure recorre el árbol sin leer ningún archivo y devuelve cuánto pesa,
// o un error si supera los límites. Sirve para rechazar antes de empezar a enviar.
func Measure(ctx context.Context, src FS, lim ZipLimits) (TreeInfo, error) {
	w := &walker{ctx: ctx, src: src, lim: lim, dir: nop, file: nop}
	err := w.walk("", "", 0)
	return w.info, err
}

// notesName es el archivo que lista lo omitido. Un nombre largo e improbable
// evita pisar un archivo real del directorio.
const notesName = "LEEME-ELEMENTOS-OMITIDOS-POR-SELENE.txt"

// WriteZip escribe un zip con el árbol de src en w, en streaming. Las
// entradas quedan bajo prefix/. No sigue enlaces, descarta nombres hostiles,
// y lo que no pueda incluir se lista dentro del zip (notesName) en lugar de
// omitirse en silencio. Un error de lectura a mitad de un archivo aborta: el
// zip incompleto no debe parecer válido.
func WriteZip(ctx context.Context, src FS, prefix string, w io.Writer, lim ZipLimits) (TreeInfo, error) {
	if validName(prefix) != nil {
		prefix = "directorio"
	}
	zw := zip.NewWriter(w)
	// El Macgtw es pequeño: compresión rápida; el tráfico es local.
	zw.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestSpeed)
	})
	wk := &walker{ctx: ctx, src: src, lim: lim, portable: true}
	wk.dir = func(rel, zrel string, e Entry) error {
		h := &zip.FileHeader{Name: prefix + "/" + zrel + "/", Method: zip.Store, Modified: e.ModTime}
		h.SetMode(e.Mode.Perm() | 0o700 | 1<<31) // directorio, siempre recorrible
		_, err := zw.CreateHeader(h)
		return err
	}
	wk.file = func(rel, zrel string, e Entry) error {
		f, err := src.Open(rel)
		if err != nil {
			wk.info.Bytes -= e.Size
			wk.info.Files--
			wk.info.skip("«%s»: no se pudo abrir (%v)", rel, err)
			return nil
		}
		defer f.Close()
		h := &zip.FileHeader{Name: prefix + "/" + zrel, Method: zip.Deflate, Modified: e.ModTime}
		h.SetMode(e.Mode.Perm())
		fw, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		// Se copian a lo sumo los bytes declarados: un archivo que crece mientras
		// se lee no puede inflar el zip más allá de lo medido.
		n, err := io.Copy(fw, io.LimitReader(ctxReader{ctx: ctx, r: f, n: new(int64)}, e.Size))
		if err != nil {
			return fmt.Errorf("leyendo «%s»: %w", rel, err)
		}
		if n != e.Size {
			wk.info.skip("«%s»: cambió mientras se descargaba (esperaba %d bytes, leyó %d); el contenido puede estar incompleto", rel, e.Size, n)
		}
		return nil
	}

	// El directorio raíz también es una entrada: se conserva aunque esté vacío.
	if _, err := zw.CreateHeader(&zip.FileHeader{Name: prefix + "/", Method: zip.Store}); err != nil {
		return wk.info, err
	}
	if err := wk.walk("", "", 0); err != nil {
		return wk.info, err
	}
	if wk.info.NSkipped > 0 || wk.info.NRenamed > 0 {
		fw, err := zw.CreateHeader(&zip.FileHeader{Name: prefix + "/" + notesName, Method: zip.Deflate})
		if err != nil {
			return wk.info, err
		}
		var b strings.Builder
		if wk.info.NSkipped > 0 {
			fmt.Fprintf(&b, "Selene no pudo incluir %d elemento(s) en este zip:\r\n\r\n", wk.info.NSkipped)
			for _, s := range wk.info.Skipped {
				b.WriteString("- " + s + "\r\n")
			}
			if wk.info.NSkipped > len(wk.info.Skipped) {
				fmt.Fprintf(&b, "\r\n... y %d más.\r\n", wk.info.NSkipped-len(wk.info.Skipped))
			}
		}
		if wk.info.NRenamed > 0 {
			fmt.Fprintf(&b, "\r\nSelene cambió %d nombre(s) que no son seguros de extraer en Windows (barras invertidas, dos puntos, nombres de dispositivo...):\r\n\r\n", wk.info.NRenamed)
			for _, s := range wk.info.Renamed {
				b.WriteString("- " + s + "\r\n")
			}
			if wk.info.NRenamed > len(wk.info.Renamed) {
				fmt.Fprintf(&b, "\r\n... y %d más.\r\n", wk.info.NRenamed-len(wk.info.Renamed))
			}
		}
		if _, err := io.WriteString(fw, b.String()); err != nil {
			return wk.info, err
		}
	}
	if err := zw.Close(); err != nil {
		return wk.info, err
	}
	return wk.info, nil
}

// ZipName devuelve el nombre del zip y la carpeta raíz dentro de él para un
// directorio remoto.
func ZipName(dir string) (folder, file string) {
	folder = path.Base(dir)
	if validName(folder) != nil {
		folder = "directorio"
	}
	return folder, folder + ".zip"
}

var _ = errors.New
