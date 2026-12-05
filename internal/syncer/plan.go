package syncer

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"
)

type Kind string

const (
	KMkdir  Kind = "mkdir"
	KCopy   Kind = "copy"   // archivo nuevo
	KUpdate Kind = "update" // archivo que cambió
	KDelete Kind = "delete" // archivo, enlace o directorio (ya vacío) del destino
	KSkip   Kind = "skip"   // no se toca; informativo
)

type Action struct {
	Kind Kind
	// Path es la ruta en el destino. Src es la ruta en el origen (copiar y
	// actualizar): difiere de Path cuando el destino no distingue mayúsculas y
	// ya tenía el elemento con otro nombre.
	Path    string
	Src     string
	IsDir   bool
	Size    int64
	ModTime time.Time
	Mode    fs.FileMode
	Reason  string
}

type Stats struct {
	Mkdir, Copy, Update, Delete, Skipped, Unchanged int
	Bytes                                           int64 // a copiar
}

type Plan struct {
	Actions  []Action
	Stats    Stats
	Warnings []string
	// Danger: motivos por los que el plan exige una confirmación reforzada.
	Danger []string
	Digest string
}

func (p *Plan) Dangerous() bool { return len(p.Danger) > 0 }

// Changes dice si ejecutar el plan modificaría algo.
func (p *Plan) Changes() bool {
	s := p.Stats
	return s.Mkdir+s.Copy+s.Update+s.Delete > 0
}

type Options struct {
	// Excludes son patrones (path.Match) sobre el nombre de cada elemento: no
	// se copian, y tampoco se borran del destino aunque no estén en el origen.
	Excludes []string
}

const (
	// mtimeTolerance absorbe la diferencia de resolución entre sistemas de
	// archivos (SFTP trabaja en segundos, NTFS en 100 ns, FAT en 2 s).
	mtimeTolerance = 2 * time.Second
	maxActions     = 200_000
)

var ErrTooManyActions = errors.New("el plan supera el máximo de operaciones; sincroniza un directorio más pequeño")

type planner struct {
	ctx      context.Context
	src, dst FS
	opt      Options
	p        *Plan
	dstTotal int
}

func (pl *planner) warn(format string, a ...any) {
	if len(pl.p.Warnings) < 500 {
		pl.p.Warnings = append(pl.p.Warnings, fmt.Sprintf(format, a...))
	}
}

func (pl *planner) add(a Action) error {
	if len(pl.p.Actions) >= maxActions {
		return ErrTooManyActions
	}
	pl.p.Actions = append(pl.p.Actions, a)
	return nil
}

func (pl *planner) excluded(name string) bool {
	for _, pat := range pl.opt.Excludes {
		if ok, _ := path.Match(pat, name); ok {
			return true
		}
	}
	return false
}

// BuildPlan compara origen y destino y devuelve lo que habría que hacer. No
// modifica nada. Falla si no se puede leer la raíz del origen.
func BuildPlan(ctx context.Context, src, dst FS, opt Options) (*Plan, error) {
	pl := &planner{ctx: ctx, src: src, dst: dst, opt: opt, p: &Plan{}}

	srcRoot, err := src.ReadDir("")
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer el directorio de origen (¿existe y tienes permiso?): %w", err)
	}
	dstRoot, err := dst.ReadDir("")
	if err != nil {
		return nil, fmt.Errorf("no se pudo leer el directorio de destino (¿existe? créalo antes de sincronizar): %w", err)
	}
	if len(srcRoot) == 0 && len(dstRoot) > 0 {
		pl.p.Danger = append(pl.p.Danger, "El origen está vacío: sincronizar borraría TODO el contenido del destino.")
	}
	if err := pl.walk("", "", true); err != nil {
		return nil, err
	}

	s := pl.p.Stats
	if s.Delete >= 10 && pl.dstTotal > 0 && s.Delete*2 >= pl.dstTotal {
		pl.p.Danger = append(pl.p.Danger,
			fmt.Sprintf("Se borrarían %d de los %d elementos del destino (la mitad o más).", s.Delete, pl.dstTotal))
	}
	pl.p.Digest = digest(pl.p.Actions)
	return pl.p, nil
}

func digest(as []Action) string {
	h := sha256.New()
	for _, a := range as {
		fmt.Fprintf(h, "%s|%s|%s|%d|%d|%o\n", a.Kind, a.Path, a.Src, a.Size, a.ModTime.Unix(), a.Mode.Perm())
	}
	return fmt.Sprintf("%x", h.Sum(nil))
}

func (pl *planner) walk(srcRel, dstRel string, dstExists bool) error {
	if err := pl.ctx.Err(); err != nil {
		return err
	}
	srcEnts, err := pl.src.ReadDir(srcRel)
	if err != nil {
		// Sin saber qué hay en el origen no se puede saber qué sobra en el
		// destino: no se borra nada dentro de este directorio.
		pl.warn("no se pudo leer «%s» en el origen (%v): no se copia ni se borra nada dentro", showRel(srcRel), err)
		return nil
	}
	var dstEnts []Entry
	if dstExists {
		dstEnts, err = pl.dst.ReadDir(dstRel)
		if err != nil {
			pl.warn("no se pudo leer «%s» en el destino (%v): se omite", showRel(dstRel), err)
			return nil
		}
		pl.dstTotal += len(dstEnts)
	}

	key := func(n string) string {
		if pl.dst.CaseInsensitive() {
			return strings.ToLower(n)
		}
		return n
	}
	dstBy := make(map[string]Entry, len(dstEnts))
	for _, e := range dstEnts {
		dstBy[key(e.Name)] = e
	}
	sort.Slice(srcEnts, func(i, j int) bool { return srcEnts[i].Name < srcEnts[j].Name })
	seen := map[string]bool{}

	for _, se := range srcEnts {
		if err := validName(se.Name); err != nil {
			pl.warn("se descartó un nombre del origen en «%s» (%q): %v", showRel(srcRel), se.Name, err)
			continue
		}
		k := key(se.Name)
		srcChild := join(srcRel, se.Name)
		if pl.excluded(se.Name) {
			seen[k] = true // lo excluido tampoco se borra del destino
			pl.p.Stats.Skipped++
			continue
		}
		if err := pl.dst.CheckName(se.Name); err != nil {
			pl.warn("se omitió «%s»: nombre no válido en el destino (%v)", srcChild, err)
			pl.p.Stats.Skipped++
			continue
		}
		if seen[k] {
			pl.warn("se omitió «%s»: colisión de nombres en el destino (solo difiere en mayúsculas)", srcChild)
			pl.p.Stats.Skipped++
			continue
		}
		seen[k] = true

		if se.Symlink || se.Special {
			why := "enlace simbólico"
			if se.Special {
				why = "archivo especial"
			}
			if err := pl.add(Action{Kind: KSkip, Path: srcChild, Reason: why + " (no se sincroniza)"}); err != nil {
				return err
			}
			pl.p.Stats.Skipped++
			continue
		}

		// En un destino que no distingue mayúsculas, el elemento ya existente
		// conserva su nombre: es el mismo.
		de, has := dstBy[k]
		dstName := se.Name
		if has {
			dstName = de.Name
		}
		dstChild := join(dstRel, dstName)

		if se.IsDir {
			if has && !de.IsDir {
				// Un archivo o enlace ocupa el lugar del directorio.
				if err := pl.add(Action{Kind: KDelete, Path: dstChild, Reason: "en el destino hay un archivo y en el origen un directorio"}); err != nil {
					return err
				}
				pl.p.Stats.Delete++
				has = false
			}
			if !has {
				if err := pl.add(Action{Kind: KMkdir, Path: dstChild, Src: srcChild, IsDir: true, Mode: se.Mode, ModTime: se.ModTime}); err != nil {
					return err
				}
				pl.p.Stats.Mkdir++
			}
			if err := pl.walk(srcChild, dstChild, has); err != nil {
				return err
			}
			continue
		}

		// archivo regular
		if has && de.IsDir && !de.Symlink {
			if _, err := pl.deleteTree(dstChild); err != nil {
				return err
			}
			has = false
		} else if has && (de.Symlink || de.Special) {
			if err := pl.add(Action{Kind: KDelete, Path: dstChild, Reason: "el destino tiene un enlace o archivo especial donde el origen tiene un archivo"}); err != nil {
				return err
			}
			pl.p.Stats.Delete++
			has = false
		}
		switch {
		case !has:
			if err := pl.add(Action{Kind: KCopy, Path: dstChild, Src: srcChild, Size: se.Size, ModTime: se.ModTime, Mode: se.Mode}); err != nil {
				return err
			}
			pl.p.Stats.Copy++
			pl.p.Stats.Bytes += se.Size
		case de.Size != se.Size || absDur(de.ModTime.Sub(se.ModTime)) > mtimeTolerance:
			if err := pl.add(Action{Kind: KUpdate, Path: dstChild, Src: srcChild, Size: se.Size, ModTime: se.ModTime, Mode: se.Mode}); err != nil {
				return err
			}
			pl.p.Stats.Update++
			pl.p.Stats.Bytes += se.Size
		default:
			pl.p.Stats.Unchanged++
		}
	}

	// Lo que está en el destino y no en el origen se borra.
	sort.Slice(dstEnts, func(i, j int) bool { return dstEnts[i].Name < dstEnts[j].Name })
	for _, de := range dstEnts {
		if seen[key(de.Name)] || pl.excluded(de.Name) {
			continue
		}
		if err := validName(de.Name); err != nil {
			continue // el destino tampoco es de fiar: no se toca lo que no se sabe nombrar
		}
		child := join(dstRel, de.Name)
		if de.IsDir && !de.Symlink {
			if _, err := pl.deleteTree(child); err != nil {
				return err
			}
			continue
		}
		if err := pl.add(Action{Kind: KDelete, Path: child, Reason: "no existe en el origen"}); err != nil {
			return err
		}
		pl.p.Stats.Delete++
	}
	return nil
}

// deleteTree planifica el borrado del directorio rel y de todo su contenido,
// primero lo de adentro. Lo excluido se conserva y, por tanto, también el
// directorio que lo contiene. Devuelve si el directorio quedará borrado.
func (pl *planner) deleteTree(rel string) (bool, error) {
	if err := pl.ctx.Err(); err != nil {
		return false, err
	}
	ents, err := pl.dst.ReadDir(rel)
	if err != nil {
		pl.warn("no se pudo leer «%s» en el destino (%v): no se borra", rel, err)
		return false, nil
	}
	pl.dstTotal += len(ents)
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name < ents[j].Name })
	all := true
	for _, e := range ents {
		if validName(e.Name) != nil {
			all = false
			continue
		}
		if pl.excluded(e.Name) {
			all = false
			continue
		}
		child := join(rel, e.Name)
		if e.IsDir && !e.Symlink {
			ok, err := pl.deleteTree(child)
			if err != nil {
				return false, err
			}
			all = all && ok
			continue
		}
		if err := pl.add(Action{Kind: KDelete, Path: child, Reason: "no existe en el origen"}); err != nil {
			return false, err
		}
		pl.p.Stats.Delete++
	}
	if !all {
		return false, nil
	}
	if err := pl.add(Action{Kind: KDelete, Path: rel, IsDir: true, Reason: "no existe en el origen"}); err != nil {
		return false, err
	}
	pl.p.Stats.Delete++
	return true, nil
}

func showRel(rel string) string {
	if rel == "" {
		return "/"
	}
	return rel
}

func absDur(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}
