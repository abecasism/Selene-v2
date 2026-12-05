package syncer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"strings"
	"time"
)

type Progress struct {
	Done, Total       int
	Bytes, TotalBytes int64
	Current           string
}

type Result struct {
	Done      Stats
	Errors    []string
	Cancelled bool
}

// Failed dice si alguna operación falló.
func (r Result) Failed() bool { return len(r.Errors) > 0 }

const maxErrors = 200

// ctxReader corta la copia de un archivo grande en cuanto se cancela.
type ctxReader struct {
	ctx    context.Context
	r      io.Reader
	n      *int64
	onRead func(total int64) // avance de la copia en curso; puede ser nil
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	n, err := c.r.Read(p)
	*c.n += int64(n)
	if c.onRead != nil && n > 0 {
		c.onRead(*c.n)
	}
	return n, err
}

// Execute aplica el plan, en orden: cada acción solo depende de las anteriores
// (el directorio se crea antes que su contenido, lo de adentro se borra antes
// que el directorio). Un error en un elemento no detiene el resto.
func Execute(ctx context.Context, plan *Plan, src, dst FS, report func(Progress)) Result {
	var res Result
	total := 0
	for _, a := range plan.Actions {
		if a.Kind != KSkip {
			total++
		}
	}
	prog := Progress{Total: total, TotalBytes: plan.Stats.Bytes}
	emit := func() {
		if report != nil {
			report(prog)
		}
	}
	fail := func(a Action, err error) {
		if len(res.Errors) < maxErrors {
			res.Errors = append(res.Errors, fmt.Sprintf("%s «%s»: %v", a.Kind, a.Path, err))
		}
	}
	// Los permisos solo se copian entre sistemas donde significan algo.
	keepMode := src.KeepsMode() && dst.KeepsMode()

	for _, a := range plan.Actions {
		if a.Kind == KSkip {
			continue
		}
		if ctx.Err() != nil {
			res.Cancelled = true
			break
		}
		prog.Current = a.Path
		emit()
		switch a.Kind {
		case KMkdir:
			if err := dst.Mkdir(a.Path); err != nil {
				// Si ya existe como directorio no es un error.
				if _, e2 := dst.ReadDir(a.Path); e2 != nil {
					fail(a, err)
					break
				}
			}
			res.Done.Mkdir++
		case KDelete:
			if err := dst.Remove(a.Path); err != nil {
				fail(a, err)
				break
			}
			res.Done.Delete++
		case KCopy, KUpdate:
			base := prog.Bytes
			var lastBytes int64
			lastEmit := time.Now()
			// Avance dentro de un archivo grande: cada MiB o cada 200 ms.
			onRead := func(cur int64) {
				if cur-lastBytes >= 1<<20 || time.Since(lastEmit) >= 200*time.Millisecond {
					lastBytes, lastEmit = cur, time.Now()
					prog.Bytes = base + cur
					emit()
				}
			}
			n, err := copyFile(ctx, src, dst, a, keepMode, onRead)
			prog.Bytes = base // si falló, lo copiado se descartó
			if err == nil {
				prog.Bytes = base + n
			}
			if err != nil {
				if ctx.Err() != nil {
					res.Cancelled = true
				} else {
					fail(a, err)
				}
				break
			}
			if a.Kind == KCopy {
				res.Done.Copy++
			} else {
				res.Done.Update++
			}
			res.Done.Bytes += n
		}
		prog.Done++
		if res.Cancelled {
			break
		}
	}
	prog.Current = ""
	emit()
	return res
}

func tmpName(p string) string {
	b := make([]byte, 6)
	rand.Read(b)
	return path.Join(path.Dir(p), ".selene-"+hex.EncodeToString(b)+".tmp")
}

// copyFile copia a un temporal y lo renombra: nunca queda un archivo a medias
// con el nombre definitivo, ni se pierde el anterior si la copia falla.
func copyFile(ctx context.Context, src, dst FS, a Action, keepMode bool, onRead func(int64)) (int64, error) {
	r, err := src.Open(a.Src)
	if err != nil {
		return 0, fmt.Errorf("abrir origen: %w", err)
	}
	defer r.Close()
	tmp := tmpName(a.Path)
	if path.Dir(a.Path) == "." {
		tmp = strings.TrimPrefix(tmp, "./")
	}
	w, err := dst.Create(tmp)
	if err != nil {
		return 0, fmt.Errorf("crear temporal: %w", err)
	}
	var n int64
	_, cerr := io.Copy(w, ctxReader{ctx: ctx, r: r, n: &n, onRead: onRead})
	if e := w.Close(); cerr == nil {
		cerr = e
	}
	if cerr != nil {
		_ = dst.Remove(tmp)
		return n, cerr
	}
	if n != a.Size {
		_ = dst.Remove(tmp)
		return n, fmt.Errorf("el archivo cambió durante la copia (esperaba %d bytes, copió %d)", a.Size, n)
	}
	var mode = a.Mode.Perm()
	if !keepMode {
		mode = 0
	}
	if err := dst.SetMeta(tmp, a.ModTime, mode); err != nil {
		_ = dst.Remove(tmp)
		return n, fmt.Errorf("fijar fecha y permisos: %w", err)
	}
	if err := dst.Rename(tmp, a.Path); err != nil {
		_ = dst.Remove(tmp)
		return n, fmt.Errorf("renombrar el temporal: %w", err)
	}
	return n, nil
}
