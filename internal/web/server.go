// Package web es la interfaz de administración de Selene: HTML renderizado
// en el servidor, htmx solo para las partes que se actualizan sin recargar
// (registro en vivo y formulario de regla desde un evento).
package web

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"selene/internal/config"
	"selene/internal/ctlsock"
	"selene/internal/policy"
	"selene/internal/sshx"
	"selene/internal/store"
)

//go:embed templates/*.html static/*
var assets embed.FS

type Server struct {
	st       *store.Store
	cfg      config.Config
	log      *slog.Logger
	pages    map[string]*template.Template
	limiter  *limiter
	now      func() time.Time
	insecure bool // sin flag Secure en cookies (solo tests con http)
	authOff  bool // web.auth = false: sin contraseña (ver hostGuard)
	// sync notifica a selene; sustituible en tests.
	sync    func() error
	ssh     *sshx.Manager
	pending *pendingStore
	syncs   *syncState
	// termIdle: inactividad tras la que se cierra un terminal (0 = sin límite por
	// defecto). Es un campo para poder acortarlo en los tests.
	termIdle time.Duration
	// termPing: cada cuánto se comprueba el canal del terminal y se manda el latido.
	termPing time.Duration
	// termDetach: cuánto sigue viva una sesión de terminal sin página conectada
	// (0 = termina con el canal). terms: las sesiones vivas.
	termDetach time.Duration
	terms      termRegistry
}

// Close cancela las sincronizaciones en curso y libera las conexiones SSH.
func (s *Server) Close() {
	s.terms.closeAll()
	s.syncs.cancelAll()
	s.ssh.Shutdown()
}

func New(st *store.Store, cfg config.Config, log *slog.Logger) (*Server, error) {
	s := &Server{st: st, cfg: cfg, log: log, limiter: newLimiter(), now: time.Now}
	s.sync = func() error { return ctlsock.Poke(cfg.Sock) }
	s.authOff = !cfg.Web.Auth
	if s.authOff {
		if err := EnsureSessionKey(st); err != nil {
			return nil, err
		}
	}
	mgr, err := sshx.NewManager(cfg.SSH.Dir, st, time.Duration(cfg.SSH.IdleMinutes)*time.Minute)
	if err != nil {
		return nil, err
	}
	s.ssh, s.pending, s.syncs = mgr, newPending(), newSyncState()
	s.termIdle = time.Duration(cfg.SSH.TerminalIdleMinutes) * time.Minute
	s.termPing = 30 * time.Second
	s.termDetach = time.Duration(cfg.SSH.TerminalDetachedMinutes) * time.Minute
	if n, err := st.FailStaleRuns(time.Now()); err == nil && n > 0 {
		log.Warn("sincronizaciones interrumpidas por un reinicio", "n", n)
	}
	funcs := template.FuncMap{
		"ruleText": ruleText,
		"ts":       func(t time.Time) string { return t.Local().Format("02/01 15:04:05") },
		"ago":      ago,
		"clientName": func(c store.Client) string {
			if c.Hostname != "" {
				return c.Hostname
			}
			return c.IP
		},
		"eq64":  func(a, b int64) bool { return a == b },
		"human": human,
		"add":   func(a, b int) int { return a + b },
		"sub":   func(a, b int) int { return a - b },
	}
	s.pages = map[string]*template.Template{}
	pageNames := []string{"login", "clients", "client", "templates", "template", "events", "ports", "error", "ssh", "terminal", "files", "sync", "syncjob", "syncrun"}
	extra := map[string][]string{
		"events":   {"templates/events_rows.html"},
		"client":   {"templates/rules.html"},
		"template": {"templates/rules.html"},
	}
	for _, n := range pageNames {
		files := append([]string{"templates/layout.html", "templates/" + n + ".html"}, extra[n]...)
		t, err := template.New(n).Funcs(funcs).ParseFS(assets, files...)
		if err != nil {
			return nil, fmt.Errorf("plantilla %s: %w", n, err)
		}
		s.pages[n] = t
	}
	for _, n := range []string{"events_rows", "rulepanel"} {
		t, err := template.New(n).Funcs(funcs).ParseFS(assets, "templates/"+n+".html")
		if err != nil {
			return nil, fmt.Errorf("plantilla %s: %w", n, err)
		}
		s.pages[n] = t
	}
	return s, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(assets, "static")
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))

	mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /login", s.loginForm)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("POST /logout", s.require(s.logout))

	mux.HandleFunc("GET /{$}", s.require(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
	}))
	mux.HandleFunc("GET /clients", s.require(s.clients))
	mux.HandleFunc("GET /clients/{id}", s.require(s.client))
	mux.HandleFunc("POST /clients/{id}/state", s.require(s.clientState))
	mux.HandleFunc("POST /clients/{id}/delete", s.require(s.clientDelete))
	mux.HandleFunc("POST /clients/{id}/events/clear", s.require(s.clientEventsClear))
	mux.HandleFunc("POST /clients/{id}/rules", s.require(s.clientRuleAdd))
	mux.HandleFunc("POST /clients/{id}/templates", s.require(s.clientTemplateAdd))
	mux.HandleFunc("POST /clients/{id}/templates/{tid}/remove", s.require(s.clientTemplateRemove))

	mux.HandleFunc("GET /templates", s.require(s.templates))
	mux.HandleFunc("POST /templates", s.require(s.templateCreate))
	mux.HandleFunc("GET /templates/{id}", s.require(s.template))
	mux.HandleFunc("POST /templates/{id}/rules", s.require(s.templateRuleAdd))
	mux.HandleFunc("POST /templates/{id}/delete", s.require(s.templateDelete))
	mux.HandleFunc("POST /rules/{id}/delete", s.require(s.ruleDelete))

	mux.HandleFunc("GET /events", s.require(s.events))
	mux.HandleFunc("GET /events/rows", s.require(s.eventRows))
	mux.HandleFunc("GET /events/{id}/rule", s.require(s.rulePanel))
	mux.HandleFunc("POST /events/{id}/preview", s.require(s.rulePreview))
	mux.HandleFunc("POST /events/{id}/rule", s.require(s.ruleFromEvent))

	mux.HandleFunc("GET /clients/{id}/ssh", s.require(s.sshHome))
	mux.HandleFunc("POST /clients/{id}/ssh/connect", s.require(s.sshConnect))
	mux.HandleFunc("POST /clients/{id}/ssh/disconnect", s.require(s.sshDisconnect))
	mux.HandleFunc("POST /clients/{id}/ssh/forget", s.require(s.sshForget))
	mux.HandleFunc("GET /clients/{id}/terminal", s.require(s.terminal))
	mux.HandleFunc("GET /clients/{id}/terminal/ws", s.require(s.terminalWS))
	mux.HandleFunc("GET /clients/{id}/terminal/sessions", s.require(s.terminalSessions))
	mux.HandleFunc("POST /clients/{id}/terminal/sessions/{slot}/close", s.require(s.terminalSessionClose))
	mux.HandleFunc("GET /clients/{id}/files", s.require(s.files))
	mux.HandleFunc("GET /clients/{id}/files/download", s.require(s.fileDownload))
	mux.HandleFunc("GET /clients/{id}/files/zip", s.require(s.fileZip))
	mux.HandleFunc("POST /clients/{id}/files/upload", s.guard(s.fileUpload, false))
	mux.HandleFunc("POST /clients/{id}/files/mkdir", s.require(s.fileMkdir))
	mux.HandleFunc("POST /clients/{id}/files/delete", s.require(s.fileDelete))

	mux.HandleFunc("GET /sync", s.require(s.syncList))
	mux.HandleFunc("POST /sync", s.require(s.syncCreate))
	mux.HandleFunc("GET /sync/{id}", s.require(s.syncJob))
	mux.HandleFunc("POST /sync/{id}/preview", s.require(s.syncPreview))
	mux.HandleFunc("POST /sync/{id}/run", s.require(s.syncRun))
	mux.HandleFunc("POST /sync/{id}/delete", s.require(s.syncDelete))
	mux.HandleFunc("GET /sync/runs/{rid}", s.require(s.syncRunPage))
	mux.HandleFunc("GET /sync/runs/{rid}/status", s.require(s.syncRunStatus))
	mux.HandleFunc("POST /sync/runs/{rid}/cancel", s.require(s.syncRunCancel))

	mux.HandleFunc("GET /ports", s.require(s.ports))
	mux.HandleFunc("POST /ports", s.require(s.portAdd))
	mux.HandleFunc("POST /ports/{id}/toggle", s.require(s.portToggle))
	mux.HandleFunc("POST /ports/{id}/delete", s.require(s.portDelete))

	var h http.Handler = mux
	if s.authOff {
		h = s.hostGuard(h)
	}
	return securityHeaders(h)
}

// ---- contexto de sesión ----

func withSession(ctx context.Context, ss session) context.Context {
	return context.WithValue(ctx, ctxKey{}, ss)
}

func sessionOf(r *http.Request) session {
	ss, _ := r.Context().Value(ctxKey{}).(session)
	return ss
}

// ---- páginas ----

type base struct {
	Title, Active, CSRF string
	Flash, FlashKind    string
	Pending             int
	AuthOff             bool // se muestra un aviso permanente y no hay "Salir"
}

func (s *Server) base(r *http.Request, w http.ResponseWriter, title, active string) base {
	b := base{Title: title, Active: active, CSRF: sessionOf(r).CSRF, AuthOff: s.authOff}
	if c, err := r.Cookie("flash"); err == nil {
		kind, msg, _ := strings.Cut(c.Value, ":")
		if m, err := url.QueryUnescape(msg); err == nil {
			b.FlashKind, b.Flash = kind, m
		}
		http.SetCookie(w, &http.Cookie{Name: "flash", Value: "", Path: "/", MaxAge: -1})
	}
	if cs, err := s.st.ListClients(); err == nil {
		for _, c := range cs {
			if c.State == store.StatePending {
				b.Pending++
			}
		}
	}
	return b
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	t := s.pages[name]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	tmpl := "layout"
	if name == "events_rows" || name == "rulepanel" {
		tmpl = name
	}
	if err := t.ExecuteTemplate(w, tmpl, data); err != nil {
		s.log.Error("render", "page", name, "err", err)
	}
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, code int, msg string) {
	w.WriteHeader(code)
	s.render(w, "error", struct {
		base
		Code int
		Msg  string
	}{s.base(r, w, "Error", ""), code, msg})
}

// flash guarda un aviso para la próxima página.
func flash(w http.ResponseWriter, kind, msg string) {
	http.SetCookie(w, &http.Cookie{Name: "flash", Value: kind + ":" + url.QueryEscape(msg), Path: "/", MaxAge: 30, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

// applied sincroniza el firewall y deja un aviso con el resultado. Un cambio
// guardado pero no aplicado se avisa como advertencia: es lo que importa saber.
func (s *Server) applied(w http.ResponseWriter, okMsg string) {
	if err := s.sync(); err != nil {
		s.log.Error("sync", "err", err)
		flash(w, "warn", "Guardado, pero NO se pudo aplicar al firewall ("+err.Error()+"). Los cambios regirán cuando selened sincronice.")
		return
	}
	flash(w, "ok", okMsg)
}

func pathID(r *http.Request, name string) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	return id, err == nil && id > 0
}

// ---- utilidades de presentación ----

func ruleText(r policy.Rule) string {
	s := r.Pattern
	if r.Proto != "" {
		s += " " + r.Proto
		if r.Port != 0 {
			s += fmt.Sprintf(":%d", r.Port)
		}
	}
	return s
}

func ago(t time.Time) string {
	d := time.Since(t)
	switch {
	case d < time.Minute:
		return "hace instantes"
	case d < time.Hour:
		return fmt.Sprintf("hace %d min", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("hace %d h", int(d.Hours()))
	}
	return fmt.Sprintf("hace %d días", int(d.Hours()/24))
}

func human(n int64) string {
	const u = "KMGT"
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	f, i := float64(n)/1024, 0
	for f >= 1024 && i < len(u)-1 {
		f /= 1024
		i++
	}
	return fmt.Sprintf("%.1f %ciB", f, u[i])
}
