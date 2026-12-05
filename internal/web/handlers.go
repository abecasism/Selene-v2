package web

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"selene/internal/policy"
	"selene/internal/store"
)

// ---- login ----

type loginPage struct {
	base
	Error      string
	NoPassword bool
}

func (s *Server) loginForm(w http.ResponseWriter, r *http.Request) {
	if s.authOff {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	_, has, _ := s.st.Setting(settingHash)
	s.render(w, "login", loginPage{base: base{Title: "Ingresar"}, NoPassword: !has})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if s.authOff {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	ip := remoteIP(r)
	now := s.now()
	if !sameOrigin(r) {
		http.Error(w, "solicitud rechazada", http.StatusForbidden)
		return
	}
	if s.limiter.blocked(ip, now) {
		w.WriteHeader(http.StatusTooManyRequests)
		s.render(w, "login", loginPage{base: base{Title: "Ingresar"}, Error: "Demasiados intentos. Espera unos minutos."})
		return
	}
	hash, has, err := s.st.Setting(settingHash)
	if err != nil || !has {
		w.WriteHeader(http.StatusServiceUnavailable)
		s.render(w, "login", loginPage{base: base{Title: "Ingresar"}, NoPassword: true})
		return
	}
	if !checkPassword(hash, r.PostFormValue("password")) {
		s.limiter.fail(ip, now)
		s.log.Warn("login fallido", "ip", ip)
		w.WriteHeader(http.StatusUnauthorized)
		s.render(w, "login", loginPage{base: base{Title: "Ingresar"}, Error: "Contraseña incorrecta."})
		return
	}
	s.limiter.ok(ip)
	if err := s.startSession(w); err != nil {
		s.log.Error("sesión", "err", err)
		http.Error(w, "error interno", http.StatusInternalServerError)
		return
	}
	s.log.Info("login", "ip", ip)
	http.Redirect(w, r, "/clients", http.StatusSeeOther)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if s.authOff {
		http.Redirect(w, r, "/clients", http.StatusSeeOther)
		return
	}
	s.endSession(w)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// ---- clientes ----

type clientRow struct {
	Client        store.Client
	Templates     []store.Template
	NClient, NTpl int
}

type clientsPage struct {
	base
	Rows []clientRow
}

func (s *Server) clients(w http.ResponseWriter, r *http.Request) {
	cs, err := s.st.ListClients()
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	snap, err := s.st.Snapshot()
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	counts := map[int64]store.ClientRow{}
	for _, c := range snap {
		counts[c.ID] = c
	}
	p := clientsPage{base: s.base(r, w, "Clientes", "clients")}
	for _, c := range cs {
		tpls, _ := s.st.ClientTemplates(c.ID)
		p.Rows = append(p.Rows, clientRow{Client: c, Templates: tpls, NClient: len(counts[c.ID].Client), NTpl: len(counts[c.ID].Template)})
	}
	s.render(w, "clients", p)
}

type clientPage struct {
	base
	Client    store.Client
	Templates []store.Template
	Available []store.Template
	Rules     []policy.Rule
	TplRules  []tplRules
	Ports     []store.PublishedRow
	Events    []eventRow
	PortHost  string
	RuleURL   string // destino del formulario de reglas
	Back      string // a dónde volver tras quitar una regla
}

type tplRules struct {
	Template store.Template
	Rules    []policy.Rule
}

func (s *Server) client(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return
	}
	c, err := s.st.GetClient(id)
	if errors.Is(err, sql.ErrNoRows) {
		s.fail(w, r, 404, "cliente no encontrado")
		return
	} else if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	p := clientPage{base: s.base(r, w, c.IP, "clients"), Client: c}
	p.RuleURL, p.Back = "/clients/"+strconv.FormatInt(id, 10)+"/rules", "/clients/"+strconv.FormatInt(id, 10)
	p.Templates, _ = s.st.ClientTemplates(id)
	all, _ := s.st.ListTemplates()
	assigned := map[int64]bool{}
	for _, t := range p.Templates {
		assigned[t.ID] = true
		rs, _ := s.st.Rules(store.Owner{TemplateID: t.ID})
		p.TplRules = append(p.TplRules, tplRules{t, rs})
	}
	for _, t := range all {
		if !assigned[t.ID] {
			p.Available = append(p.Available, t)
		}
	}
	p.Rules, _ = s.st.Rules(store.Owner{ClientID: id})
	pub, _ := s.st.ListPublished()
	for _, x := range pub {
		if x.ClientID == id {
			p.Ports = append(p.Ports, x)
		}
	}
	p.PortHost = hostOnly(r.Host)
	evs, _ := s.st.ListEvents(store.EventFilter{ClientID: id, Limit: 25})
	p.Events = s.eventRows2(evs)
	s.render(w, "client", p)
}

func hostOnly(h string) string {
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.Contains(h[i:], "]") {
		return h[:i]
	}
	return h
}

func (s *Server) clientState(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return
	}
	st := store.State(r.PostFormValue("state"))
	if st != store.StateEnabled && st != store.StateDisabled {
		s.fail(w, r, 400, "estado inválido")
		return
	}
	if err := s.st.SetState(id, st); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	msg := "Cliente habilitado."
	if st == store.StateDisabled {
		msg = "Cliente deshabilitado: se cortaron sus conexiones."
	}
	s.applied(w, msg)
	http.Redirect(w, r, backTo(r, "/clients"), http.StatusSeeOther)
}

// backTo solo admite rutas internas (evita redirecciones abiertas).
func backTo(r *http.Request, def string) string {
	b := r.PostFormValue("back")
	if strings.HasPrefix(b, "/") && !strings.HasPrefix(b, "//") && !strings.Contains(b, "\\") {
		return b
	}
	return def
}

func (s *Server) clientDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return
	}
	c, err := s.st.GetClient(id)
	if err != nil {
		s.fail(w, r, 404, "cliente no encontrado")
		return
	}
	if c.State == store.StateEnabled {
		s.fail(w, r, 409, "Deshabilita el cliente antes de eliminarlo.")
		return
	}
	if err := s.st.DeleteClient(id); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.applied(w, "Cliente eliminado.")
	http.Redirect(w, r, "/clients", http.StatusSeeOther)
}

// clientEventsClear borra el historial de consultas de un cliente. No toca
// reglas ni el estado del cliente, y no hace falta reaplicar el firewall.
func (s *Server) clientEventsClear(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return
	}
	if _, err := s.st.GetClient(id); err != nil {
		s.fail(w, r, 404, "cliente no encontrado")
		return
	}
	n, err := s.st.ClearClientEvents(id)
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.log.Info("historial borrado", "client", id, "eventos", n)
	flash(w, "ok", fmt.Sprintf("Historial borrado (%d registros).", n))
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

// ruleFromForm arma una regla a partir de los campos del formulario.
func ruleFromForm(r *http.Request) (policy.Rule, error) {
	rule := policy.Rule{
		Action:  policy.Action(r.PostFormValue("action")),
		Pattern: strings.TrimSpace(r.PostFormValue("pattern")),
		Proto:   r.PostFormValue("proto"),
		Comment: strings.TrimSpace(r.PostFormValue("comment")),
	}
	rule.Kind = policy.GuessKind(rule.Pattern)
	if p := strings.TrimSpace(r.PostFormValue("port")); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return rule, errors.New("puerto inválido")
		}
		rule.Port = uint16(n)
	}
	if rule.Kind == policy.KindDomain && (rule.Proto != "" || rule.Port != 0) {
		return rule, errors.New("las reglas de dominio no admiten protocolo ni puerto (se aplican a todo el dominio)")
	}
	_, err := rule.Normalize()
	return rule, err
}

func (s *Server) clientRuleAdd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return
	}
	rule, err := ruleFromForm(r)
	if err != nil {
		flash(w, "err", err.Error())
		http.Redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
		return
	}
	if _, err := s.st.AddRule(store.Owner{ClientID: id}, rule, s.now()); err != nil {
		flash(w, "err", err.Error())
	} else {
		s.applied(w, "Regla agregada.")
	}
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) clientTemplateAdd(w http.ResponseWriter, r *http.Request) {
	id, ok1 := pathID(r, "id")
	tid, err := strconv.ParseInt(r.PostFormValue("template_id"), 10, 64)
	if !ok1 || err != nil {
		s.fail(w, r, 400, "datos inválidos")
		return
	}
	if err := s.st.AssignTemplate(id, tid); err != nil {
		flash(w, "err", err.Error())
	} else {
		s.applied(w, "Plantilla asignada.")
	}
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) clientTemplateRemove(w http.ResponseWriter, r *http.Request) {
	id, ok1 := pathID(r, "id")
	tid, ok2 := pathID(r, "tid")
	if !ok1 || !ok2 {
		s.fail(w, r, 400, "datos inválidos")
		return
	}
	if err := s.st.UnassignTemplate(id, tid); err != nil {
		flash(w, "err", err.Error())
	} else {
		s.applied(w, "Plantilla quitada.")
	}
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) ruleDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "regla inválida")
		return
	}
	if err := s.st.DeleteRule(id); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.applied(w, "Regla eliminada.")
	http.Redirect(w, r, backTo(r, "/clients"), http.StatusSeeOther)
}

// ---- plantillas ----

type templatesPage struct {
	base
	Templates []tplSummary
}

type tplSummary struct {
	Template         store.Template
	NRules, NClients int
}

func (s *Server) templates(w http.ResponseWriter, r *http.Request) {
	ts, err := s.st.ListTemplates()
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	p := templatesPage{base: s.base(r, w, "Plantillas", "templates")}
	for _, t := range ts {
		rs, _ := s.st.Rules(store.Owner{TemplateID: t.ID})
		cs, _ := s.st.TemplateClients(t.ID)
		p.Templates = append(p.Templates, tplSummary{t, len(rs), len(cs)})
	}
	s.render(w, "templates", p)
}

func (s *Server) templateCreate(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PostFormValue("name"))
	if name == "" || len(name) > 64 {
		flash(w, "err", "El nombre debe tener entre 1 y 64 caracteres.")
		http.Redirect(w, r, "/templates", http.StatusSeeOther)
		return
	}
	id, err := s.st.CreateTemplate(name, strings.TrimSpace(r.PostFormValue("comment")))
	if err != nil {
		flash(w, "err", "No se pudo crear (¿ya existe una con ese nombre?).")
		http.Redirect(w, r, "/templates", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/templates/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

type templatePage struct {
	base
	Template store.Template
	Rules    []policy.Rule
	Clients  []store.Client
	RuleURL  string
	Back     string
}

func (s *Server) template(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "plantilla inválida")
		return
	}
	t, err := s.st.GetTemplate(id)
	if err != nil {
		s.fail(w, r, 404, "plantilla no encontrada")
		return
	}
	p := templatePage{base: s.base(r, w, t.Name, "templates"), Template: t}
	p.RuleURL, p.Back = "/templates/"+strconv.FormatInt(id, 10)+"/rules", "/templates/"+strconv.FormatInt(id, 10)
	p.Rules, _ = s.st.Rules(store.Owner{TemplateID: id})
	p.Clients, _ = s.st.TemplateClients(id)
	s.render(w, "template", p)
}

func (s *Server) templateRuleAdd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "plantilla inválida")
		return
	}
	rule, err := ruleFromForm(r)
	if err != nil {
		flash(w, "err", err.Error())
	} else if _, err := s.st.AddRule(store.Owner{TemplateID: id}, rule, s.now()); err != nil {
		flash(w, "err", err.Error())
	} else {
		s.applied(w, "Regla agregada a la plantilla.")
	}
	http.Redirect(w, r, "/templates/"+strconv.FormatInt(id, 10), http.StatusSeeOther)
}

func (s *Server) templateDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "plantilla inválida")
		return
	}
	if err := s.st.DeleteTemplate(id); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.applied(w, "Plantilla eliminada.")
	http.Redirect(w, r, "/templates", http.StatusSeeOther)
}
