package store

import (
	"database/sql"
	"errors"
	"time"

	"selene/internal/policy"
)

// Consultas pensadas para la interfaz web.

type Client struct {
	ID                int64
	MAC, IP, Hostname string
	State             State
	FirstSeen         time.Time
	LastSeen          time.Time
}

type Template struct {
	ID            int64
	Name, Comment string
}

const clientCols = "id, mac, ip, hostname, state, first_seen, last_seen"

func scanClient(sc interface{ Scan(...any) error }) (Client, error) {
	var c Client
	var st string
	var fs, ls int64
	if err := sc.Scan(&c.ID, &c.MAC, &c.IP, &c.Hostname, &st, &fs, &ls); err != nil {
		return c, err
	}
	c.State, c.FirstSeen, c.LastSeen = State(st), time.Unix(fs, 0), time.Unix(ls, 0)
	return c, nil
}

func (s *Store) GetClient(id int64) (Client, error) {
	return scanClient(s.db.QueryRow("SELECT "+clientCols+" FROM clients WHERE id = ?", id))
}

// ListClients ordena primero los pendientes (requieren atención) y luego por IP.
func (s *Store) ListClients() ([]Client, error) {
	rows, err := s.db.Query("SELECT " + clientCols + " FROM clients ORDER BY (state = 'pending') DESC, id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) DeleteClient(id int64) error {
	_, err := s.db.Exec("DELETE FROM clients WHERE id = ?", id)
	return err
}

func (s *Store) ListTemplates() ([]Template, error) {
	return s.queryTemplates("SELECT id, name, comment FROM templates ORDER BY name")
}

func (s *Store) queryTemplates(q string, args ...any) ([]Template, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Template
	for rows.Next() {
		var t Template
		if err := rows.Scan(&t.ID, &t.Name, &t.Comment); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (s *Store) GetTemplate(id int64) (Template, error) {
	var t Template
	err := s.db.QueryRow("SELECT id, name, comment FROM templates WHERE id = ?", id).Scan(&t.ID, &t.Name, &t.Comment)
	return t, err
}

func (s *Store) DeleteTemplate(id int64) error {
	_, err := s.db.Exec("DELETE FROM templates WHERE id = ?", id)
	return err
}

func (s *Store) ClientTemplates(clientID int64) ([]Template, error) {
	return s.queryTemplates(`SELECT t.id, t.name, t.comment FROM templates t
		JOIN client_templates ct ON ct.template_id = t.id WHERE ct.client_id = ? ORDER BY t.name`, clientID)
}

func (s *Store) UnassignTemplate(clientID, templateID int64) error {
	_, err := s.db.Exec("DELETE FROM client_templates WHERE client_id = ? AND template_id = ?", clientID, templateID)
	return err
}

func (s *Store) TemplateClients(templateID int64) ([]Client, error) {
	rows, err := s.db.Query(`SELECT c.id, c.mac, c.ip, c.hostname, c.state, c.first_seen, c.last_seen
		FROM clients c JOIN client_templates ct ON ct.client_id = c.id WHERE ct.template_id = ? ORDER BY c.id`, templateID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Client
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// Rules devuelve las reglas de un dueño (cliente o plantilla) en orden de alta.
func (s *Store) Rules(o Owner) ([]policy.Rule, error) {
	switch {
	case o.ClientID != 0 && o.TemplateID == 0:
		return s.queryRules("SELECT id, action, kind, pattern, proto, port, comment FROM rules WHERE client_id = ? ORDER BY id", o.ClientID)
	case o.TemplateID != 0 && o.ClientID == 0:
		return s.queryRules("SELECT id, action, kind, pattern, proto, port, comment FROM rules WHERE template_id = ? ORDER BY id", o.TemplateID)
	}
	return nil, errors.New("el dueño debe ser un cliente o una plantilla")
}

// GetRule devuelve una regla y su dueño.
func (s *Store) GetRule(id int64) (policy.Rule, Owner, error) {
	var r policy.Rule
	var c, t sql.NullInt64
	err := s.db.QueryRow(`SELECT id, action, kind, pattern, proto, port, comment, client_id, template_id
		FROM rules WHERE id = ?`, id).Scan(&r.ID, &r.Action, &r.Kind, &r.Pattern, &r.Proto, &r.Port, &r.Comment, &c, &t)
	return r, Owner{ClientID: c.Int64, TemplateID: t.Int64}, err
}

func (s *Store) GetEvent(id int64) (Event, error) {
	evs, err := s.queryEvents("WHERE id = ?", []any{id}, 1)
	if err != nil {
		return Event{}, err
	}
	if len(evs) == 0 {
		return Event{}, sql.ErrNoRows
	}
	return evs[0], nil
}

// Setting lee un ajuste; ok=false si no existe.
func (s *Store) Setting(key string) (val string, ok bool, err error) {
	err = s.db.QueryRow("SELECT value FROM settings WHERE key = ?", key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return val, err == nil, err
}

func (s *Store) SetSetting(key, val string) error {
	_, err := s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
		ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, val)
	return err
}

// SSHSettings es lo recordado para conectarse por SSH a un cliente.
type SSHSettings struct {
	User    string
	Port    int
	HostKey string // línea authorized_keys; vacío si aún no se confirmó
}

// SSHSettings devuelve los ajustes del cliente (con valores por defecto si
// todavía no hay registro).
func (s *Store) SSHSettings(clientID int64) (SSHSettings, error) {
	out := SSHSettings{Port: 22}
	err := s.db.QueryRow("SELECT user, port, host_key FROM client_ssh WHERE client_id = ?", clientID).
		Scan(&out.User, &out.Port, &out.HostKey)
	if errors.Is(err, sql.ErrNoRows) {
		return out, nil
	}
	return out, err
}

func (s *Store) SetSSHTarget(clientID int64, user string, port int) error {
	_, err := s.db.Exec(`INSERT INTO client_ssh (client_id, user, port) VALUES (?, ?, ?)
		ON CONFLICT(client_id) DO UPDATE SET user = excluded.user, port = excluded.port`, clientID, user, port)
	return err
}

// HostKey y SetHostKey implementan sshx.Store.
func (s *Store) HostKey(clientID int64) (string, error) {
	cfg, err := s.SSHSettings(clientID)
	return cfg.HostKey, err
}

func (s *Store) SetHostKey(clientID int64, line string) error {
	_, err := s.db.Exec(`INSERT INTO client_ssh (client_id, host_key) VALUES (?, ?)
		ON CONFLICT(client_id) DO UPDATE SET host_key = excluded.host_key`, clientID, line)
	return err
}

func (s *Store) ForgetHostKey(clientID int64) error {
	_, err := s.db.Exec("UPDATE client_ssh SET host_key = '' WHERE client_id = ?", clientID)
	return err
}
