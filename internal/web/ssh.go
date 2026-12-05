package web

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"selene/internal/sshx"
	"selene/internal/store"
)

// ---- confirmaciones de clave de host pendientes ----

// pendingStore guarda, unos minutos y solo en memoria, los datos de una
// conexión que quedó a la espera de que se confirme la huella del host. Así la
// contraseña no viaja de vuelta en el HTML de la página de confirmación.
type pendingStore struct {
	mu sync.Mutex
	m  map[string]pendingConnect
}

type pendingConnect struct {
	clientID int64
	user     string
	port     int
	password string
	fp       string
	expires  time.Time
}

func newPending() *pendingStore { return &pendingStore{m: map[string]pendingConnect{}} }

func (p *pendingStore) put(pc pendingConnect) string {
	b := make([]byte, 18)
	rand.Read(b)
	tok := b64.EncodeToString(b)
	pc.expires = time.Now().Add(3 * time.Minute)
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m { // poda
		if time.Now().After(v.expires) {
			delete(p.m, k)
		}
	}
	p.m[tok] = pc
	return tok
}

// take devuelve y borra la entrada (un solo uso).
func (p *pendingStore) take(tok string, clientID int64) (pendingConnect, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pc, ok := p.m[tok]
	delete(p.m, tok)
	if !ok || pc.clientID != clientID || time.Now().After(pc.expires) {
		return pendingConnect{}, false
	}
	return pc, true
}

// ---- página de conexión ----

type connInfo struct {
	User, Addr string
	Since      time.Time
}

type pendingInfo struct{ Token, Fingerprint, KeyType, File string }

type sshPage struct {
	base
	Client      store.Client
	Settings    store.SSHSettings
	PubKey      string
	Connected   *connInfo
	Confirm     *pendingInfo // huella a confirmar (no llamar Pending: choca con base.Pending)
	Fingerprint string       // huella de la clave de host fijada
	Err         string
	ErrKind     string
	Changed     *struct{ Have, Got string }
}

func (s *Server) clientOr404(w http.ResponseWriter, r *http.Request) (store.Client, bool) {
	id, ok := pathID(r, "id")
	if !ok {
		s.fail(w, r, 404, "cliente inválido")
		return store.Client{}, false
	}
	c, err := s.st.GetClient(id)
	if err != nil {
		s.fail(w, r, 404, "cliente no encontrado")
		return store.Client{}, false
	}
	return c, true
}

func (s *Server) sshPageFor(r *http.Request, w http.ResponseWriter, c store.Client) sshPage {
	p := sshPage{base: s.base(r, w, "Acceso a "+c.IP, "clients"), Client: c, PubKey: s.ssh.PublicKey()}
	p.Settings, _ = s.st.SSHSettings(c.ID)
	if conn, ok := s.ssh.Get(c.ID); ok {
		p.Connected = &connInfo{User: conn.User, Addr: conn.Addr, Since: conn.Since}
	}
	if p.Settings.HostKey != "" {
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(p.Settings.HostKey)); err == nil {
			p.Fingerprint = ssh.FingerprintSHA256(k)
		}
	}
	return p
}

func (s *Server) sshHome(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clientOr404(w, r)
	if !ok {
		return
	}
	s.render(w, "ssh", s.sshPageFor(r, w, c))
}

func (s *Server) sshConnect(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clientOr404(w, r)
	if !ok {
		return
	}
	page := func(f func(*sshPage)) {
		p := s.sshPageFor(r, w, c)
		f(&p)
		s.render(w, "ssh", p)
	}
	saved, _ := s.st.SSHSettings(c.ID)

	var user, password, trust string
	port := saved.Port
	if tok := r.PostFormValue("token"); tok != "" {
		pc, ok := s.pending.take(tok, c.ID)
		if !ok {
			page(func(p *sshPage) {
				p.Err, p.ErrKind = "La confirmación venció. Vuelve a intentar la conexión.", "err"
			})
			return
		}
		user, port, password, trust = pc.user, pc.port, pc.password, pc.fp
	} else {
		user = strings.TrimSpace(r.PostFormValue("user"))
		password = r.PostFormValue("password")
		if v := strings.TrimSpace(r.PostFormValue("port")); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > 65535 {
				page(func(p *sshPage) { p.Err, p.ErrKind = "Puerto inválido.", "err" })
				return
			}
			port = n
		}
	}
	if user == "" || len(user) > 64 || strings.ContainsAny(user, " \t\r\n\x00") {
		page(func(p *sshPage) { p.Err, p.ErrKind = "Indica un usuario válido (sin espacios).", "err" })
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	// El destino es siempre la IP registrada del cliente, nunca un valor del formulario.
	_, err := s.ssh.Connect(ctx, sshx.Target{ClientID: c.ID, Host: c.IP, Port: port, User: user, Password: password, Trust: trust})
	var unk *sshx.UnknownHostKeyError
	var chg *sshx.HostKeyChangedError
	switch {
	case err == nil:
		_ = s.st.SetSSHTarget(c.ID, user, port)
		s.log.Info("ssh conectado", "client", c.ID, "ip", c.IP, "user", user, "admin", remoteIP(r))
		// Sin aviso de "conectado": la barra del terminal ya muestra usuario y destino.
		http.Redirect(w, r, "/clients/"+strconv.FormatInt(c.ID, 10)+"/terminal", http.StatusSeeOther)
	case errors.As(err, &unk):
		tok := s.pending.put(pendingConnect{clientID: c.ID, user: user, port: port, password: password, fp: unk.Fingerprint})
		page(func(p *sshPage) {
			p.Settings.User, p.Settings.Port = user, port
			p.Confirm = &pendingInfo{Token: tok, Fingerprint: unk.Fingerprint, KeyType: unk.KeyType, File: sshx.HostKeyFile(unk.KeyType)}
		})
	case errors.As(err, &chg):
		s.log.Warn("clave de host cambiada", "client", c.ID, "ip", c.IP, "admin", remoteIP(r))
		w.WriteHeader(http.StatusConflict)
		page(func(p *sshPage) {
			p.ErrKind = "danger"
			p.Changed = &struct{ Have, Got string }{chg.Have, chg.Got}
		})
	case errors.Is(err, sshx.ErrAuth):
		page(func(p *sshPage) {
			p.Settings.User, p.Settings.Port = user, port
			p.Err, p.ErrKind = "El cliente rechazó la autenticación. Instala la clave pública de Selene en ~/.ssh/authorized_keys del usuario, o ingresa su contraseña.", "err"
		})
	default:
		s.log.Warn("ssh: no conecta", "client", c.ID, "err", err)
		page(func(p *sshPage) {
			p.Settings.User, p.Settings.Port = user, port
			p.Err, p.ErrKind = "No se pudo conectar: "+err.Error(), "err"
		})
	}
}

func (s *Server) sshDisconnect(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clientOr404(w, r)
	if !ok {
		return
	}
	s.ssh.Close(c.ID)
	flash(w, "ok", "Conexión SSH cerrada.")
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(c.ID, 10)+"/ssh", http.StatusSeeOther)
}

// sshForget olvida la clave fijada del host: es la única forma de aceptar una
// clave distinta, y exige una acción explícita separada.
func (s *Server) sshForget(w http.ResponseWriter, r *http.Request) {
	c, ok := s.clientOr404(w, r)
	if !ok {
		return
	}
	s.ssh.Close(c.ID)
	if err := s.st.ForgetHostKey(c.ID); err != nil {
		s.fail(w, r, 500, err.Error())
		return
	}
	s.log.Warn("clave de host olvidada", "client", c.ID, "ip", c.IP, "admin", remoteIP(r))
	flash(w, "warn", "Clave del host olvidada. En la próxima conexión se pedirá confirmar la huella otra vez.")
	http.Redirect(w, r, "/clients/"+strconv.FormatInt(c.ID, 10)+"/ssh", http.StatusSeeOther)
}

// needConn devuelve la conexión del cliente o redirige a la página de conexión.
func (s *Server) needConn(w http.ResponseWriter, r *http.Request) (store.Client, *sshx.Conn, bool) {
	c, ok := s.clientOr404(w, r)
	if !ok {
		return c, nil, false
	}
	conn, ok := s.ssh.Get(c.ID)
	if !ok {
		flash(w, "warn", "No hay conexión SSH con este cliente. Conéctate primero.")
		http.Redirect(w, r, "/clients/"+strconv.FormatInt(c.ID, 10)+"/ssh", http.StatusSeeOther)
		return c, nil, false
	}
	return c, conn, true
}

var _ = fmt.Sprintf
