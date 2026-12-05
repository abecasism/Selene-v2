package web

import (
	"slices"
	"strconv"
	"strings"

	"net/http"

	"selene/internal/store"
)

type portsPage struct {
	base
	Rows     []portRow
	Clients  []store.Client
	PortHost string
	AdminTCP []uint16
}

type portRow struct {
	store.PublishedRow
	Client store.Client
}

func (s *Server) ports(w http.ResponseWriter, r *http.Request) {
	rows, err := s.st.ListPublished()
	if err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	cs, _ := s.st.ListClients()
	byID := map[int64]store.Client{}
	for _, c := range cs {
		byID[c.ID] = c
	}
	p := portsPage{base: s.base(r, w, "Puertos publicados", "ports"), Clients: cs, PortHost: hostOnly(r.Host), AdminTCP: s.cfg.Admin.TCP}
	for _, x := range rows {
		p.Rows = append(p.Rows, portRow{x, byID[x.ClientID]})
	}
	s.render(w, "ports", p)
}

func (s *Server) portAdd(w http.ResponseWriter, r *http.Request) {
	back := func(kind, msg string) {
		flash(w, kind, msg)
		http.Redirect(w, r, "/ports", http.StatusSeeOther)
	}
	cid, err1 := strconv.ParseInt(r.PostFormValue("client"), 10, 64)
	hp, err2 := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("host_port")), 10, 16)
	cp, err3 := strconv.ParseUint(strings.TrimSpace(r.PostFormValue("client_port")), 10, 16)
	proto := r.PostFormValue("proto")
	if err1 != nil || err2 != nil || err3 != nil || hp == 0 || cp == 0 || (proto != "tcp" && proto != "udp") {
		back("err", "Datos inválidos: revisa cliente, protocolo y puertos (1 a 65535).")
		return
	}
	// Un puerto de administración de Macgtw no se puede publicar: el DNAT lo
	// desviaría hacia el cliente y se perdería el acceso a la UI.
	if proto == "tcp" && slices.Contains(s.cfg.Admin.TCP, uint16(hp)) {
		back("err", "El puerto "+strconv.Itoa(int(hp))+" lo usa Macgtw para administración.")
		return
	}
	if _, err := s.st.GetClient(cid); err != nil {
		back("err", "El cliente no existe.")
		return
	}
	if _, err := s.st.AddPublished(cid, proto, uint16(hp), uint16(cp)); err != nil {
		back("err", "No se pudo publicar (¿ese puerto de Macgtw ya está en uso?).")
		return
	}
	s.applied(w, "Puerto publicado.")
	http.Redirect(w, r, "/ports", http.StatusSeeOther)
}

func (s *Server) portToggle(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "publicación inválida")
		return
	}
	on := r.PostFormValue("enabled") == "1"
	if err := s.st.SetPublishedEnabled(id, on); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	if on {
		s.applied(w, "Publicación activada.")
	} else {
		s.applied(w, "Publicación desactivada.")
	}
	http.Redirect(w, r, "/ports", http.StatusSeeOther)
}

func (s *Server) portDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "publicación inválida")
		return
	}
	if err := s.st.DeletePublished(id); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.applied(w, "Publicación eliminada.")
	http.Redirect(w, r, "/ports", http.StatusSeeOther)
}
