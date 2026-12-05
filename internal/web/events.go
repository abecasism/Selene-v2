package web

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"selene/internal/policy"
	"selene/internal/store"
)

// ---- filas del registro ----

type eventRow struct {
	Event       store.Event
	ClientLabel string
	Target      string // lo principal: dominio o IP:puerto
	Detail      string // lo secundario: IP:puerto cuando hay dominio
	RuleDesc    string
}

type lookups struct {
	clients   map[int64]store.Client
	templates map[int64]string
}

func (s *Server) lookups() lookups {
	l := lookups{clients: map[int64]store.Client{}, templates: map[int64]string{}}
	cs, _ := s.st.ListClients()
	for _, c := range cs {
		l.clients[c.ID] = c
	}
	ts, _ := s.st.ListTemplates()
	for _, t := range ts {
		l.templates[t.ID] = t.Name
	}
	return l
}

func (s *Server) eventRows2(evs []store.Event) []eventRow {
	l := s.lookups()
	out := make([]eventRow, 0, len(evs))
	for _, e := range evs {
		r := eventRow{Event: e, ClientLabel: e.SrcIP}
		if c, ok := l.clients[e.ClientID]; ok && c.Hostname != "" {
			r.ClientLabel = c.Hostname
		}
		hostport := e.DstIP
		if e.Port != 0 && e.DstIP != "" {
			hostport = fmt.Sprintf("%s:%d", e.DstIP, e.Port)
		}
		if e.Proto != "" && e.Source == "conn" {
			hostport += " " + e.Proto
		}
		switch {
		case e.Domain != "":
			r.Target, r.Detail = e.Domain, hostport
		default:
			r.Target = hostport
		}
		switch {
		case e.RuleID != 0:
			rule, owner, err := s.st.GetRule(e.RuleID)
			switch {
			case err != nil:
				r.RuleDesc = "regla eliminada"
			case owner.TemplateID != 0:
				r.RuleDesc = fmt.Sprintf("%s %s (plantilla %s)", rule.Action, ruleText(rule), l.templates[owner.TemplateID])
			default:
				r.RuleDesc = fmt.Sprintf("%s %s (cliente)", rule.Action, ruleText(rule))
			}
		case e.Level == policy.LevelDisabled:
			r.RuleDesc = "cliente no habilitado"
		default:
			r.RuleDesc = "sin regla (bloqueo por defecto)"
		}
		out = append(out, r)
	}
	return out
}

// ---- página del registro ----

type eventFilter struct {
	Client int64
	Result string // all | blocked | allowed
	Q      string
	Since  string // 1h | 24h | 7d | all
}

func parseFilter(r *http.Request) eventFilter {
	q := r.URL.Query()
	f := eventFilter{Result: q.Get("result"), Q: strings.TrimSpace(q.Get("q")), Since: q.Get("since")}
	f.Client, _ = strconv.ParseInt(q.Get("client"), 10, 64)
	if f.Result != "blocked" && f.Result != "allowed" {
		f.Result = "all"
	}
	if f.Since != "1h" && f.Since != "7d" && f.Since != "all" {
		f.Since = "24h"
	}
	return f
}

func (f eventFilter) query() string {
	v := url.Values{}
	if f.Client != 0 {
		v.Set("client", strconv.FormatInt(f.Client, 10))
	}
	v.Set("result", f.Result)
	v.Set("since", f.Since)
	if f.Q != "" {
		v.Set("q", f.Q)
	}
	return v.Encode()
}

func (s *Server) filtered(f eventFilter) ([]eventRow, error) {
	ef := store.EventFilter{ClientID: f.Client, Text: f.Q, Limit: 300}
	switch f.Result {
	case "blocked":
		no := false
		ef.Allowed = &no
	case "allowed":
		yes := true
		ef.Allowed = &yes
	}
	if d := map[string]time.Duration{"1h": time.Hour, "24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour}[f.Since]; d != 0 {
		ef.Since = s.now().Add(-d)
	}
	evs, err := s.st.ListEvents(ef)
	if err != nil {
		return nil, err
	}
	return s.eventRows2(evs), nil
}

type eventsPage struct {
	base
	Filter  eventFilter
	Query   string
	Clients []store.Client
	Rows    []eventRow
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	f := parseFilter(r)
	rows, err := s.filtered(f)
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	cs, _ := s.st.ListClients()
	s.render(w, "events", eventsPage{base: s.base(r, w, "Registro", "events"), Filter: f, Query: f.query(), Clients: cs, Rows: rows})
}

// eventRows devuelve solo las filas (para el refresco periódico con htmx).
func (s *Server) eventRows(w http.ResponseWriter, r *http.Request) {
	rows, err := s.filtered(parseFilter(r))
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	s.partial(w, "events_rows", "events_rows", struct {
		Rows []eventRow
		CSRF string
	}{rows, sessionOf(r).CSRF})
}

func (s *Server) partial(w http.ResponseWriter, page, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.pages[page].ExecuteTemplate(w, name, data); err != nil {
		s.log.Error("render", "tmpl", name, "err", err)
	}
}

// ---- crear regla desde un evento ----

type ownerOpt struct{ Value, Label string }

type panelData struct {
	CSRF        string
	Event       eventRow
	Owners      []ownerOpt
	Suggestions []string
	Owner       string
	Action      string
	Pattern     string
	Proto       string
	Port        string
	Comment     string
	Msg, Kind   string // resultado de la última acción
	Done        bool
}

func suggestions(e store.Event) []string {
	var out []string
	add := func(s string) {
		for _, x := range out {
			if x == s {
				return
			}
		}
		out = append(out, s)
	}
	if d := e.Domain; d != "" {
		add(d)
		add("*." + d)
		if labels := strings.Split(d, "."); len(labels) >= 3 {
			add("*." + strings.Join(labels[1:], "."))
		}
	}
	if a, err := netip.ParseAddr(e.DstIP); err == nil {
		add(a.String())
		if a.Is4() {
			add(netip.PrefixFrom(a, 24).Masked().String())
		}
	}
	return out
}

func (s *Server) panelFor(r *http.Request, id int64) (panelData, store.Client, error) {
	e, err := s.st.GetEvent(id)
	if err != nil {
		return panelData{}, store.Client{}, err
	}
	c, err := s.st.GetClient(e.ClientID)
	if err != nil {
		return panelData{}, store.Client{}, fmt.Errorf("el cliente de este evento ya no existe")
	}
	p := panelData{CSRF: sessionOf(r).CSRF, Event: s.eventRows2([]store.Event{e})[0]}
	name := c.Hostname
	if name == "" {
		name = c.IP
	}
	p.Owners = []ownerOpt{{"c", "Este cliente (" + name + ")"}}
	tpls, _ := s.st.ClientTemplates(c.ID)
	for _, t := range tpls {
		p.Owners = append(p.Owners, ownerOpt{"t" + strconv.FormatInt(t.ID, 10), "Plantilla: " + t.Name})
	}
	p.Suggestions = suggestions(e)
	p.Owner = "c"
	p.Action = "allow"
	if e.Allowed {
		p.Action = "block"
	}
	if e.Domain != "" {
		p.Pattern = e.Domain
	} else {
		p.Pattern = e.DstIP
		// Sin dominio la regla es por IP: por mínimo privilegio se propone
		// limitarla al protocolo y puerto observados.
		if e.Proto == "tcp" || e.Proto == "udp" {
			p.Proto = e.Proto
			if e.Port != 0 {
				p.Port = strconv.Itoa(int(e.Port))
			}
		}
	}
	return p, c, nil
}

func (s *Server) rulePanel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "evento inválido", 400)
		return
	}
	p, _, err := s.panelFor(r, id)
	if err != nil {
		p.CSRF = sessionOf(r).CSRF
		p.Msg, p.Kind = err.Error(), "err"
	}
	s.partial(w, "rulepanel", "rulepanel", p)
}

// ownerFrom interpreta el selector de dueño ("c" o "t<ID>") y verifica que la
// plantilla esté asignada al cliente del evento.
func (s *Server) ownerFrom(sel string, c store.Client) (store.Owner, error) {
	if sel == "c" {
		return store.Owner{ClientID: c.ID}, nil
	}
	tid, err := strconv.ParseInt(strings.TrimPrefix(sel, "t"), 10, 64)
	if err != nil || !strings.HasPrefix(sel, "t") {
		return store.Owner{}, fmt.Errorf("destino de la regla inválido")
	}
	tpls, _ := s.st.ClientTemplates(c.ID)
	for _, t := range tpls {
		if t.ID == tid {
			return store.Owner{TemplateID: tid}, nil
		}
	}
	return store.Owner{}, fmt.Errorf("esa plantilla no está asignada al cliente")
}

func (s *Server) ruleFromEvent(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "evento inválido", 400)
		return
	}
	p, c, err := s.panelFor(r, id)
	if err != nil {
		p.CSRF = sessionOf(r).CSRF
		p.Msg, p.Kind = err.Error(), "err"
		s.partial(w, "rulepanel", "rulepanel", p)
		return
	}
	p.Owner, p.Action = r.PostFormValue("owner"), r.PostFormValue("action")
	p.Pattern, p.Proto = strings.TrimSpace(r.PostFormValue("pattern")), r.PostFormValue("proto")
	p.Port, p.Comment = strings.TrimSpace(r.PostFormValue("port")), strings.TrimSpace(r.PostFormValue("comment"))

	fail := func(msg string) {
		p.Msg, p.Kind = msg, "err"
		s.partial(w, "rulepanel", "rulepanel", p)
	}
	rule, err := ruleFromForm(r)
	if err != nil {
		fail(err.Error())
		return
	}
	owner, err := s.ownerFrom(p.Owner, c)
	if err != nil {
		fail(err.Error())
		return
	}
	rid, err := s.st.AddRule(owner, rule, s.now())
	if err != nil {
		fail(err.Error())
		return
	}
	msg := fmt.Sprintf("Regla #%d creada: %s %s.", rid, rule.Action, ruleText(rule))
	if err := s.sync(); err != nil {
		p.Msg, p.Kind = msg+" Pero NO se pudo aplicar al firewall: "+err.Error(), "warn"
	} else {
		p.Msg, p.Kind = msg+" Ya rige.", "ok"
	}
	p.Done = true
	if c.State != store.StateEnabled {
		p.Msg += " El cliente no está habilitado: no tendrá efecto hasta habilitarlo."
	}
	w.Header().Set("HX-Trigger", "refreshEvents")
	s.partial(w, "rulepanel", "rulepanel", p)
}

// ---- vista previa del efecto ----

type flip struct {
	Client, Target string
	Now, After     bool
}

type effect struct {
	Err      string
	Note     string
	Checked  int
	Flips    int
	Examples []flip
}

func queryOf(e store.Event) policy.Query {
	q := policy.Query{Domain: e.Domain, Proto: e.Proto, Port: e.Port}
	if a, err := netip.ParseAddr(e.DstIP); err == nil {
		q.IP = a
	}
	return q
}

// computeEffect compara, sobre los últimos eventos de cada cliente alcanzado,
// el resultado actual con el que tendría agregando la regla. La comparación
// supone al cliente habilitado para aislar el efecto de la regla.
func (s *Server) computeEffect(o store.Owner, rule policy.Rule) effect {
	var ef effect
	snap, err := s.st.Snapshot()
	if err != nil {
		ef.Err = err.Error()
		return ef
	}
	inTemplate := map[int64]bool{}
	if o.TemplateID != 0 {
		cs, _ := s.st.TemplateClients(o.TemplateID)
		for _, c := range cs {
			inTemplate[c.ID] = true
		}
	}
	seen := map[string]bool{}
	var notEnabled []string
	for _, c := range snap {
		if !(o.ClientID == c.ID || inTemplate[c.ID]) {
			continue
		}
		cur, err1 := policy.New(true, c.Client, c.Template)
		nc, nt := append([]policy.Rule(nil), c.Client...), append([]policy.Rule(nil), c.Template...)
		if o.ClientID != 0 {
			nc = append(nc, rule)
		} else {
			nt = append(nt, rule)
		}
		nxt, err2 := policy.New(true, nc, nt)
		if err1 != nil || err2 != nil {
			ef.Err = "regla inválida"
			return ef
		}
		if c.State != store.StateEnabled {
			label := c.Hostname
			if label == "" {
				label = c.IP
			}
			notEnabled = append(notEnabled, label)
		}
		evs, _ := s.st.ListEvents(store.EventFilter{ClientID: c.ID, Limit: 200})
		for _, e := range evs {
			q := queryOf(e)
			a, b := cur.Decide(q).Allowed, nxt.Decide(q).Allowed
			// Cada fila representa Count intentos: una fila "×200" pesa 200.
			w := max(e.Count, 1)
			ef.Checked += w
			if a == b {
				continue
			}
			ef.Flips += w
			row := s.eventRows2([]store.Event{e})[0]
			key := fmt.Sprintf("%d|%s|%t", c.ID, row.Target, b)
			if !seen[key] && len(ef.Examples) < 6 {
				seen[key] = true
				ef.Examples = append(ef.Examples, flip{Client: row.ClientLabel, Target: row.Target, Now: a, After: b})
			}
		}
	}
	if len(notEnabled) > 0 {
		ef.Note = "No habilitado(s): " + strings.Join(notEnabled, ", ") + ". La regla no tendrá efecto hasta habilitarlos."
	}
	return ef
}

func (s *Server) rulePreview(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		http.Error(w, "evento inválido", 400)
		return
	}
	_, c, err := s.panelFor(r, id)
	if err != nil {
		s.partial(w, "rulepanel", "preview", effect{Err: err.Error()})
		return
	}
	rule, err := ruleFromForm(r)
	if err != nil {
		s.partial(w, "rulepanel", "preview", effect{Err: err.Error()})
		return
	}
	owner, err := s.ownerFrom(r.PostFormValue("owner"), c)
	if err != nil {
		s.partial(w, "rulepanel", "preview", effect{Err: err.Error()})
		return
	}
	s.partial(w, "rulepanel", "preview", s.computeEffect(owner, rule))
}
