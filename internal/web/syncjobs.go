package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"selene/internal/sshx"
	"selene/internal/store"
	"selene/internal/syncer"
)

// ---- estado en memoria: planes previsualizados y ejecuciones ----

type planRec struct {
	jobID int64
	plan  *syncer.Plan
	at    time.Time
}

type runState struct {
	mu        sync.Mutex
	ID, JobID int64
	JobName   string
	Status    string // running | ok | errors | cancelled | failed
	Prog      syncer.Progress
	Result    syncer.Result
	Started   time.Time
	Finished  time.Time
	Summary   string
	cancel    context.CancelFunc
}

type syncState struct {
	mu     sync.Mutex
	plans  map[string]planRec
	runs   map[int64]*runState
	active map[int64]int64 // trabajo -> ejecución en curso
}

func newSyncState() *syncState {
	return &syncState{plans: map[string]planRec{}, runs: map[int64]*runState{}, active: map[int64]int64{}}
}

const planTTL = 20 * time.Minute

func (ss *syncState) putPlan(jobID int64, p *syncer.Plan) string {
	b := make([]byte, 18)
	rand.Read(b)
	tok := b64.EncodeToString(b)
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for k, v := range ss.plans {
		if time.Since(v.at) > planTTL {
			delete(ss.plans, k)
		}
	}
	ss.plans[tok] = planRec{jobID: jobID, plan: p, at: time.Now()}
	return tok
}

// takePlan devuelve y borra el plan: una vista previa se aprueba una sola vez.
func (ss *syncState) takePlan(tok string, jobID int64) (*syncer.Plan, bool) {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	rec, ok := ss.plans[tok]
	delete(ss.plans, tok)
	if !ok || rec.jobID != jobID || time.Since(rec.at) > planTTL {
		return nil, false
	}
	return rec.plan, true
}

func (ss *syncState) cancelAll() {
	ss.mu.Lock()
	defer ss.mu.Unlock()
	for _, r := range ss.runs {
		if r.cancel != nil {
			r.cancel()
		}
	}
}

// ---- apertura de extremos ----

type needSSHError struct{ clientID int64 }

func (e needSSHError) Error() string { return "no hay conexión SSH con el cliente" }

// openEndpoint devuelve el sistema de archivos de un extremo, una función para
// liberarlo y, si es un cliente, su conexión SSH.
func (s *Server) openEndpoint(ep store.SyncEndpoint, label string) (syncer.FS, func(), *sshx.Conn, error) {
	switch ep.Kind {
	case "client":
		conn, ok := s.ssh.Get(ep.ClientID)
		if !ok {
			return nil, nil, nil, needSSHError{ep.ClientID}
		}
		cl, err := conn.SFTP()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("el cliente no ofrece SFTP: %w", err)
		}
		return syncer.NewSFTP(cl, ep.Path, label), func() { cl.Close() }, conn, nil
	case "host":
		hd := s.cfg.Sync.HostDir
		if hd == "" {
			return nil, nil, nil, errors.New("no hay carpeta compartida con el host configurada (sync.host_dir)")
		}
		hr, err := os.OpenRoot(hd)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("no se pudo abrir la carpeta del host: %w", err)
		}
		root := hr
		if ep.Path != "" {
			// OpenRoot desde la raíz confina: un enlace dentro de la carpeta no
			// puede llevar el subdirectorio fuera de ella.
			root, err = hr.OpenRoot(ep.Path)
			hr.Close()
			if errors.Is(err, os.ErrNotExist) {
				return nil, nil, nil, fmt.Errorf("el directorio «%s» no existe en la carpeta compartida del host: créalo antes de sincronizar", ep.Path)
			}
			if err != nil {
				return nil, nil, nil, fmt.Errorf("no se pudo abrir «%s» en la carpeta del host (¿es un enlace que sale de ella?): %w", ep.Path, err)
			}
		}
		return syncer.NewLocal(root, label, s.cfg.Sync.StrictNames), func() { root.Close() }, nil, nil
	}
	return nil, nil, nil, errors.New("tipo de extremo inválido")
}

// cleanHostRel normaliza una ruta relativa a la carpeta del host.
func cleanHostRel(p string) (string, error) {
	p = strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
	if strings.ContainsRune(p, 0) || strings.HasPrefix(p, "/") {
		return "", errors.New("la ruta del host debe ser relativa a la carpeta compartida")
	}
	p = path.Clean(p)
	if p == ".." || strings.HasPrefix(p, "../") {
		return "", errors.New("la ruta del host no puede salir de la carpeta compartida")
	}
	if p == "." {
		return "", nil
	}
	return p, nil
}

func (s *Server) validateEndpoint(kind string, clientID int64, p string) (store.SyncEndpoint, error) {
	switch kind {
	case "client":
		if _, err := s.st.GetClient(clientID); err != nil {
			return store.SyncEndpoint{}, errors.New("el cliente no existe")
		}
		cp := cleanRemote(strings.TrimSpace(p), "")
		if cp == "" || cp == "/" {
			return store.SyncEndpoint{}, errors.New("la ruta del cliente debe ser absoluta y no puede ser «/»")
		}
		return store.SyncEndpoint{Kind: "client", ClientID: clientID, Path: cp}, nil
	case "host":
		if s.cfg.Sync.HostDir == "" {
			return store.SyncEndpoint{}, errors.New("no hay carpeta compartida con el host configurada (sync.host_dir)")
		}
		hp, err := cleanHostRel(p)
		if err != nil {
			return store.SyncEndpoint{}, err
		}
		return store.SyncEndpoint{Kind: "host", Path: hp}, nil
	}
	return store.SyncEndpoint{}, errors.New("tipo de extremo inválido")
}

// overlaps dice si dos rutas de un mismo cliente se contienen entre sí:
// sincronizar un directorio con su propio interior borraría datos del origen.
func overlaps(a, b string) bool {
	a, b = strings.TrimSuffix(a, "/")+"/", strings.TrimSuffix(b, "/")+"/"
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

func parseExcludes(raw string) (string, error) {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.ContainsAny(line, "/\\") || len(line) > 100 {
			return "", fmt.Errorf("patrón inválido «%s»: es un nombre (como node_modules o *.log), sin barras", line)
		}
		if _, err := path.Match(line, "x"); err != nil {
			return "", fmt.Errorf("patrón inválido «%s»: %v", line, err)
		}
		out = append(out, line)
	}
	if len(out) > 50 {
		return "", errors.New("demasiados patrones de exclusión (máximo 50)")
	}
	return strings.Join(out, "\n"), nil
}

func excludeList(raw string) []string {
	var out []string
	for _, l := range strings.Split(raw, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// ---- páginas ----

type jobView struct {
	Job                store.SyncJob
	SrcLabel, DstLabel string
	Last               *store.SyncRun
}

type syncPage struct {
	base
	Jobs    []jobView
	Clients []store.Client
	HostDir string
	Form    map[string]string
	Err     string
}

func (s *Server) endpointLabel(ep store.SyncEndpoint, clients map[int64]store.Client) string {
	if ep.Kind == "host" {
		if ep.Path == "" {
			return "host: (carpeta compartida)"
		}
		return "host: " + ep.Path
	}
	c := clients[ep.ClientID]
	name := c.Hostname
	if name == "" {
		name = c.IP
	}
	return name + ": " + ep.Path
}

func (s *Server) clientMap() map[int64]store.Client {
	cs, _ := s.st.ListClients()
	m := map[int64]store.Client{}
	for _, c := range cs {
		m[c.ID] = c
	}
	return m
}

func (s *Server) syncList(w http.ResponseWriter, r *http.Request) {
	s.renderSyncList(w, r, nil, "")
}

func (s *Server) renderSyncList(w http.ResponseWriter, r *http.Request, form map[string]string, errMsg string) {
	jobs, _ := s.st.ListSyncJobs()
	cm := s.clientMap()
	p := syncPage{base: s.base(r, w, "Sincronización", "sync"), HostDir: s.cfg.Sync.HostDir, Form: form, Err: errMsg}
	p.Clients, _ = s.st.ListClients()
	for _, j := range jobs {
		v := jobView{Job: j, SrcLabel: s.endpointLabel(j.Src, cm), DstLabel: s.endpointLabel(j.Dst, cm)}
		if runs, _ := s.st.ListSyncRuns(j.ID, 1); len(runs) > 0 {
			v.Last = &runs[0]
		}
		p.Jobs = append(p.Jobs, v)
	}
	if form == nil {
		p.Form = map[string]string{}
	}
	s.render(w, "sync", p)
}

func (s *Server) syncCreate(w http.ResponseWriter, r *http.Request) {
	form := map[string]string{}
	for _, k := range []string{"name", "src_kind", "src_client", "src_path", "dst_kind", "dst_client", "dst_path", "excludes"} {
		form[k] = r.PostFormValue(k)
	}
	fail := func(msg string) {
		w.WriteHeader(http.StatusUnprocessableEntity)
		s.renderSyncList(w, r, form, msg)
	}
	name := strings.TrimSpace(form["name"])
	if name == "" || len(name) > 64 {
		fail("El nombre debe tener entre 1 y 64 caracteres.")
		return
	}
	sc, _ := strconv.ParseInt(form["src_client"], 10, 64)
	dc, _ := strconv.ParseInt(form["dst_client"], 10, 64)
	if form["src_kind"] == "host" && form["dst_kind"] == "host" {
		fail("Uno de los dos extremos debe ser un cliente.")
		return
	}
	src, err := s.validateEndpoint(form["src_kind"], sc, form["src_path"])
	if err != nil {
		fail("Origen: " + err.Error())
		return
	}
	dst, err := s.validateEndpoint(form["dst_kind"], dc, form["dst_path"])
	if err != nil {
		fail("Destino: " + err.Error())
		return
	}
	if src.Kind == "client" && dst.Kind == "client" && src.ClientID == dst.ClientID && overlaps(src.Path, dst.Path) {
		fail("Origen y destino se superponen (uno contiene al otro): sincronizarlos borraría datos del origen.")
		return
	}
	ex, err := parseExcludes(form["excludes"])
	if err != nil {
		fail(err.Error())
		return
	}
	id, err := s.st.CreateSyncJob(store.SyncJob{Name: name, Src: src, Dst: dst, Excludes: ex}, s.now())
	if err != nil {
		fail("No se pudo crear (¿ya existe un trabajo con ese nombre?).")
		return
	}
	http.Redirect(w, r, "/sync/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// ---- detalle del trabajo y vista previa ----

type actionView struct {
	Path, Size, Reason string
	IsDir              bool
}

type planView struct {
	Token     string
	Stats     syncer.Stats
	Bytes     string
	Danger    []string
	Warnings  []string
	NWarnings int
	Deletes   []actionView
	Copies    []actionView
	Mkdirs    []actionView
	Skips     []actionView
	More      map[string]int // elementos no mostrados por lista
	Changes   bool
	AckDelete bool // exige marcar la casilla
	NeedWord  bool // exige escribir BORRAR
	Stale     bool // el contenido cambió desde la vista previa anterior
}

type jobPage struct {
	base
	Job      store.SyncJob
	SrcLabel string
	DstLabel string
	Excludes []string
	Runs     []store.SyncRun
	Plan     *planView
	Err      string
	NeedSSH  int64 // cliente al que hay que conectarse por SSH
	Running  int64 // ejecución en curso de este trabajo
	HostDir  string
}

const listLimit = 200

func (s *Server) buildPlanView(tok string, p *syncer.Plan, stale bool) *planView {
	v := &planView{Token: tok, Stats: p.Stats, Bytes: human(p.Stats.Bytes), Danger: p.Danger,
		NWarnings: len(p.Warnings), Changes: p.Changes(), Stale: stale, More: map[string]int{}}
	v.Warnings = p.Warnings
	if len(v.Warnings) > 50 {
		v.Warnings = v.Warnings[:50]
	}
	add := func(list *[]actionView, key string, a syncer.Action) {
		if len(*list) >= listLimit {
			v.More[key]++
			return
		}
		*list = append(*list, actionView{Path: a.Path, Size: human(a.Size), Reason: a.Reason, IsDir: a.IsDir})
	}
	for _, a := range p.Actions {
		switch a.Kind {
		case syncer.KDelete:
			add(&v.Deletes, "delete", a)
		case syncer.KCopy, syncer.KUpdate:
			add(&v.Copies, "copy", a)
		case syncer.KMkdir:
			add(&v.Mkdirs, "mkdir", a)
		case syncer.KSkip:
			add(&v.Skips, "skip", a)
		}
	}
	v.AckDelete = p.Stats.Delete > 0
	v.NeedWord = p.Dangerous()
	return v
}

func (s *Server) jobFromPath(w http.ResponseWriter, r *http.Request) (store.SyncJob, bool) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "trabajo inválido")
		return store.SyncJob{}, false
	}
	j, err := s.st.GetSyncJob(id)
	if err != nil {
		s.fail(w, r, 404, "trabajo no encontrado")
		return store.SyncJob{}, false
	}
	return j, true
}

func (s *Server) jobPage(r *http.Request, w http.ResponseWriter, j store.SyncJob) jobPage {
	cm := s.clientMap()
	p := jobPage{base: s.base(r, w, j.Name, "sync"), Job: j, SrcLabel: s.endpointLabel(j.Src, cm),
		DstLabel: s.endpointLabel(j.Dst, cm), Excludes: excludeList(j.Excludes), HostDir: s.cfg.Sync.HostDir}
	p.Runs, _ = s.st.ListSyncRuns(j.ID, 10)
	s.syncs.mu.Lock()
	p.Running = s.syncs.active[j.ID]
	s.syncs.mu.Unlock()
	return p
}

func (s *Server) syncJob(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobFromPath(w, r)
	if !ok {
		return
	}
	s.render(w, "syncjob", s.jobPage(r, w, j))
}

// openBoth abre origen y destino. Devuelve una función que los libera.
func (s *Server) openBoth(j store.SyncJob) (src, dst syncer.FS, conns []*sshx.Conn, closeAll func(), err error) {
	var closers []func()
	closeAll = func() {
		for _, c := range closers {
			c()
		}
	}
	var c1, c2 *sshx.Conn
	var cl1, cl2 func()
	src, cl1, c1, err = s.openEndpoint(j.Src, "origen")
	if err != nil {
		return nil, nil, nil, closeAll, err
	}
	closers = append(closers, cl1)
	dst, cl2, c2, err = s.openEndpoint(j.Dst, "destino")
	if err != nil {
		closeAll()
		return nil, nil, nil, func() {}, err
	}
	closers = append(closers, cl2)
	for _, c := range []*sshx.Conn{c1, c2} {
		if c != nil {
			conns = append(conns, c)
		}
	}
	return src, dst, conns, closeAll, nil
}

func (s *Server) renderJobErr(w http.ResponseWriter, r *http.Request, j store.SyncJob, err error, code int) {
	p := s.jobPage(r, w, j)
	var ns needSSHError
	if errors.As(err, &ns) {
		p.NeedSSH = ns.clientID
		p.Err = "Para sincronizar hace falta una conexión SSH con el cliente."
	} else {
		p.Err = err.Error()
	}
	w.WriteHeader(code)
	s.render(w, "syncjob", p)
}

func (s *Server) syncPreview(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobFromPath(w, r)
	if !ok {
		return
	}
	src, dst, _, closeAll, err := s.openBoth(j)
	if err != nil {
		s.renderJobErr(w, r, j, err, http.StatusConflict)
		return
	}
	defer closeAll()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	plan, err := syncer.BuildPlan(ctx, src, dst, syncer.Options{Excludes: excludeList(j.Excludes)})
	if err != nil {
		s.renderJobErr(w, r, j, err, http.StatusBadGateway)
		return
	}
	p := s.jobPage(r, w, j)
	p.Plan = s.buildPlanView(s.syncs.putPlan(j.ID, plan), plan, false)
	s.render(w, "syncjob", p)
}

func (s *Server) syncDelete(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobFromPath(w, r)
	if !ok {
		return
	}
	if err := s.st.DeleteSyncJob(j.ID); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	flash(w, "ok", "Trabajo eliminado.")
	http.Redirect(w, r, "/sync", http.StatusSeeOther)
}

// ---- ejecución ----

func (s *Server) syncRun(w http.ResponseWriter, r *http.Request) {
	j, ok := s.jobFromPath(w, r)
	if !ok {
		return
	}
	approved, ok := s.syncs.takePlan(r.PostFormValue("token"), j.ID)
	if !ok {
		s.renderJobErr(w, r, j, errors.New("La vista previa venció o ya se usó. Genera una nueva."), http.StatusConflict)
		return
	}
	if approved.Stats.Delete > 0 && r.PostFormValue("ack") != "1" {
		s.renderJobErr(w, r, j, errors.New("Debes marcar la casilla que confirma el borrado en el destino. Genera la vista previa otra vez."), http.StatusUnprocessableEntity)
		return
	}
	if approved.Dangerous() && strings.TrimSpace(r.PostFormValue("word")) != "BORRAR" {
		s.renderJobErr(w, r, j, errors.New("Este plan es peligroso: debes escribir BORRAR para confirmarlo. Genera la vista previa otra vez."), http.StatusUnprocessableEntity)
		return
	}

	src, dst, conns, closeAll, err := s.openBoth(j)
	if err != nil {
		s.renderJobErr(w, r, j, err, http.StatusConflict)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	fresh, err := syncer.BuildPlan(ctx, src, dst, syncer.Options{Excludes: excludeList(j.Excludes)})
	cancel()
	if err != nil {
		closeAll()
		s.renderJobErr(w, r, j, err, http.StatusBadGateway)
		return
	}
	// Solo se ejecuta lo que se previsualizó: si algo cambió, hay que verlo de nuevo.
	if fresh.Digest != approved.Digest {
		closeAll()
		p := s.jobPage(r, w, j)
		p.Plan = s.buildPlanView(s.syncs.putPlan(j.ID, fresh), fresh, true)
		w.WriteHeader(http.StatusConflict)
		s.render(w, "syncjob", p)
		return
	}

	rs, err := s.startRun(j, fresh, src, dst, conns, closeAll, remoteIP(r))
	if err != nil {
		closeAll()
		s.renderJobErr(w, r, j, err, http.StatusConflict)
		return
	}
	http.Redirect(w, r, "/sync/runs/"+strconv.FormatInt(rs.ID, 10), http.StatusSeeOther)
}

func (s *Server) startRun(j store.SyncJob, plan *syncer.Plan, src, dst syncer.FS, conns []*sshx.Conn, closeAll func(), admin string) (*runState, error) {
	s.syncs.mu.Lock()
	if _, busy := s.syncs.active[j.ID]; busy {
		s.syncs.mu.Unlock()
		return nil, errors.New("este trabajo ya se está ejecutando")
	}
	s.syncs.mu.Unlock()

	id, err := s.st.StartSyncRun(j.ID, s.now())
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	rs := &runState{ID: id, JobID: j.ID, JobName: j.Name, Status: "running", Started: s.now(), cancel: cancel,
		Prog: syncer.Progress{Total: plan.Stats.Mkdir + plan.Stats.Copy + plan.Stats.Update + plan.Stats.Delete, TotalBytes: plan.Stats.Bytes}}
	s.syncs.mu.Lock()
	s.syncs.runs[id] = rs
	s.syncs.active[j.ID] = id
	s.syncs.mu.Unlock()

	var releases []func()
	for _, c := range conns {
		releases = append(releases, c.Acquire()) // que el reaper no cierre la conexión a mitad
	}
	s.log.Info("sincronización iniciada", "job", j.Name, "run", id, "copiar", plan.Stats.Copy, "actualizar", plan.Stats.Update,
		"borrar", plan.Stats.Delete, "bytes", plan.Stats.Bytes, "admin", admin)

	go func() {
		defer closeAll()
		defer func() {
			for _, rel := range releases {
				rel()
			}
		}()
		res := syncer.Execute(ctx, plan, src, dst, func(p syncer.Progress) {
			rs.mu.Lock()
			rs.Prog = p
			rs.mu.Unlock()
			for _, c := range conns {
				c.Touch()
			}
		})
		status := "ok"
		switch {
		case res.Cancelled:
			status = "cancelled"
		case res.Failed():
			status = "errors"
		}
		d := res.Done
		summary := fmt.Sprintf("%d copiados, %d actualizados, %d borrados, %d directorios creados, %s; %d errores",
			d.Copy, d.Update, d.Delete, d.Mkdir, human(d.Bytes), len(res.Errors))
		rs.mu.Lock()
		rs.Status, rs.Result, rs.Finished, rs.Summary = status, res, s.now(), summary
		rs.mu.Unlock()
		if err := s.st.FinishSyncRun(id, status, summary, s.now()); err != nil {
			s.log.Error("guardando resultado de sincronización", "err", err)
		}
		s.syncs.mu.Lock()
		delete(s.syncs.active, j.ID)
		s.syncs.mu.Unlock()
		s.log.Info("sincronización terminada", "job", j.Name, "run", id, "estado", status, "resumen", summary)
	}()
	return rs, nil
}

// ---- progreso ----

type runView struct {
	CSRF              string
	ID, JobID         int64
	JobName           string
	Status            string
	Running           bool
	Done, Tot         int
	Percent           int
	Bytes, TotalBytes string
	Current           string
	Summary           string
	Errors            []string
	MoreErrors        int
	Started           time.Time
	Finished          time.Time
}

func (s *Server) runViewOf(r *http.Request, rid int64) (runView, bool) {
	v := runView{CSRF: sessionOf(r).CSRF, ID: rid}
	s.syncs.mu.Lock()
	rs := s.syncs.runs[rid]
	s.syncs.mu.Unlock()
	if rs != nil {
		rs.mu.Lock()
		defer rs.mu.Unlock()
		v.JobID, v.JobName, v.Status, v.Running = rs.JobID, rs.JobName, rs.Status, rs.Status == "running"
		v.Done, v.Tot = rs.Prog.Done, rs.Prog.Total
		v.Bytes, v.TotalBytes = human(rs.Prog.Bytes), human(rs.Prog.TotalBytes)
		v.Current, v.Summary, v.Started, v.Finished = rs.Prog.Current, rs.Summary, rs.Started, rs.Finished
		v.Errors = rs.Result.Errors
		v.Percent = percentOf(rs.Prog, rs.Status == "running")
	} else {
		dbr, err := s.st.GetSyncRun(rid)
		if err != nil {
			return v, false
		}
		j, _ := s.st.GetSyncJob(dbr.JobID)
		v.JobID, v.JobName, v.Status, v.Running = dbr.JobID, j.Name, dbr.Status, false
		v.Summary, v.Started, v.Finished, v.Percent = dbr.Summary, dbr.Started, dbr.Finished, 100
	}
	if len(v.Errors) > 50 {
		v.MoreErrors, v.Errors = len(v.Errors)-50, v.Errors[:50]
	}
	return v, true
}

// percentOf calcula el avance. Con datos por copiar se mide en bytes (un solo
// archivo enorme no debe mostrarse como "50%" por ser 1 de 2 operaciones); sin
// bytes, por operaciones. Mientras corre nunca llega a 100: faltan los borrados
// y el cierre.
func percentOf(p syncer.Progress, running bool) int {
	if !running {
		return 100
	}
	pct := 0
	switch {
	case p.TotalBytes > 0:
		pct = int(p.Bytes * 100 / p.TotalBytes)
	case p.Total > 0:
		pct = p.Done * 100 / p.Total
	}
	return min(max(pct, 0), 99)
}

type runPage struct {
	base
	Run runView
}

func (s *Server) syncRunPage(w http.ResponseWriter, r *http.Request) {
	rid, ok := pathID(r, "rid")
	if !ok {
		s.fail(w, r, 404, "ejecución inválida")
		return
	}
	v, ok := s.runViewOf(r, rid)
	if !ok {
		s.fail(w, r, 404, "ejecución no encontrada")
		return
	}
	s.render(w, "syncrun", runPage{base: s.base(r, w, "Sincronización "+v.JobName, "sync"), Run: v})
}

func (s *Server) syncRunStatus(w http.ResponseWriter, r *http.Request) {
	rid, ok := pathID(r, "rid")
	if !ok {
		http.Error(w, "ejecución inválida", 404)
		return
	}
	v, ok := s.runViewOf(r, rid)
	if !ok {
		http.Error(w, "ejecución no encontrada", 404)
		return
	}
	s.partial(w, "syncrun", "runstatus", v)
}

func (s *Server) syncRunCancel(w http.ResponseWriter, r *http.Request) {
	rid, ok := pathID(r, "rid")
	if !ok {
		s.fail(w, r, 404, "ejecución inválida")
		return
	}
	s.syncs.mu.Lock()
	rs := s.syncs.runs[rid]
	s.syncs.mu.Unlock()
	if rs != nil && rs.cancel != nil {
		rs.cancel()
		s.log.Info("sincronización cancelada", "run", rid, "admin", remoteIP(r))
	}
	http.Redirect(w, r, "/sync/runs/"+strconv.FormatInt(rid, 10), http.StatusSeeOther)
}
