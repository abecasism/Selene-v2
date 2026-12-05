// Package store persiste el estado de Selene en SQLite (driver sin CGO).
package store

import (
	"database/sql"
	_ "embed"
	"fmt"
	"os"
	"strings"
	"time"

	"selene/internal/policy"

	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schemaV1 string

//go:embed schema2.sql
var schemaV2 string

//go:embed schema3.sql
var schemaV3 string

//go:embed schema4.sql
var schemaV4 string

//go:embed schema5.sql
var schemaV5 string

// Migraciones por versión. Para cambiar el esquema se agrega un elemento;
// nunca se edita uno ya publicado.
var migrations = []string{schemaV1, schemaV2, schemaV3, schemaV4, schemaV5}

type State string

const (
	StatePending  State = "pending"
	StateEnabled  State = "enabled"
	StateDisabled State = "disabled"
)

type Store struct{ db *sql.DB }

// Open abre (o crea) la base y aplica migraciones pendientes.
func Open(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	// Un escritor a la vez evita SQLITE_BUSY; la carga es baja.
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	var v int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return err
	}
	for i := v; i < len(migrations); i++ {
		tx, err := s.db.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(migrations[i]); err != nil {
			tx.Rollback()
			return fmt.Errorf("migración %d: %w", i+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version = %d", i+1)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

// UpsertClient registra un lease. Un cliente nuevo queda "pending" (sin salida).
func (s *Store) UpsertClient(mac, ip, hostname string, now time.Time) (id int64, err error) {
	mac = strings.ToLower(mac)
	t := now.Unix()
	err = s.db.QueryRow(`
		INSERT INTO clients (mac, ip, hostname, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET
		  ip = excluded.ip,
		  hostname = CASE WHEN excluded.hostname <> '' THEN excluded.hostname ELSE hostname END,
		  last_seen = excluded.last_seen
		RETURNING id`, mac, ip, hostname, t, t).Scan(&id)
	return
}

func (s *Store) SetState(clientID int64, st State) error {
	res, err := s.db.Exec("UPDATE clients SET state = ? WHERE id = ?", string(st), clientID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func (s *Store) CreateTemplate(name, comment string) (int64, error) {
	res, err := s.db.Exec("INSERT INTO templates (name, comment) VALUES (?, ?)", name, comment)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) AssignTemplate(clientID, templateID int64) error {
	_, err := s.db.Exec("INSERT OR IGNORE INTO client_templates (client_id, template_id) VALUES (?, ?)", clientID, templateID)
	return err
}

// Owner identifica el dueño de una regla: exactamente uno debe ser distinto de 0.
type Owner struct{ ClientID, TemplateID int64 }

// AddRule valida, normaliza y guarda una regla.
func (s *Store) AddRule(o Owner, r policy.Rule, now time.Time) (int64, error) {
	if (o.ClientID == 0) == (o.TemplateID == 0) {
		return 0, fmt.Errorf("la regla debe pertenecer a un cliente o a una plantilla")
	}
	n, err := r.Normalize()
	if err != nil {
		return 0, err
	}
	res, err := s.db.Exec(`
		INSERT INTO rules (client_id, template_id, action, kind, pattern, proto, port, comment, created_at)
		VALUES (nullif(?,0), nullif(?,0), ?, ?, ?, ?, ?, ?, ?)`,
		o.ClientID, o.TemplateID, n.Action, n.Kind, n.Pattern, n.Proto, n.Port, n.Comment, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeleteRule(id int64) error {
	_, err := s.db.Exec("DELETE FROM rules WHERE id = ?", id)
	return err
}

// LoadPolicy arma la política efectiva de un cliente: sus reglas, más las de
// todas sus plantillas (mismo nivel entre sí).
func (s *Store) LoadPolicy(clientID int64) (*policy.Policy, error) {
	var state string
	if err := s.db.QueryRow("SELECT state FROM clients WHERE id = ?", clientID).Scan(&state); err != nil {
		return nil, err
	}
	client, err := s.queryRules("SELECT id, action, kind, pattern, proto, port, comment FROM rules WHERE client_id = ? ORDER BY id", clientID)
	if err != nil {
		return nil, err
	}
	tpl, err := s.queryRules(`
		SELECT r.id, r.action, r.kind, r.pattern, r.proto, r.port, r.comment
		FROM rules r JOIN client_templates ct ON ct.template_id = r.template_id
		WHERE ct.client_id = ? ORDER BY r.id`, clientID)
	if err != nil {
		return nil, err
	}
	return policy.New(state == string(StateEnabled), client, tpl)
}

func (s *Store) queryRules(q string, args ...any) ([]policy.Rule, error) {
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []policy.Rule
	for rows.Next() {
		var r policy.Rule
		if err := rows.Scan(&r.ID, &r.Action, &r.Kind, &r.Pattern, &r.Proto, &r.Port, &r.Comment); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Event es una entrada del registro de actividad. Los eventos idénticos se
// agregan en una fila: TS es la última vez, First la primera y Count cuántas.
type Event struct {
	ID       int64
	TS       time.Time
	First    time.Time
	Count    int
	ClientID int64 // 0 si el cliente ya no existe
	SrcIP    string
	Source   string // dns | conn | sni
	Domain   string
	DstIP    string
	Proto    string
	Port     uint16
	Allowed  bool
	Level    policy.Level
	RuleID   int64 // 0 si no hubo regla
}

// AddEvent registra un evento. Si ya existe uno idéntico (mismo cliente,
// origen, dominio, destino, protocolo, puerto, resultado, nivel y regla) se
// incrementa su contador y se actualiza la última vez, en vez de agregar otra fila.
func (s *Store) AddEvent(e Event) error {
	n := e.Count
	if n < 1 {
		n = 1
	}
	ms := e.TS.UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// IS compara también NULL (cliente borrado o evento sin regla).
	res, err := tx.Exec(`UPDATE events SET count = count + ?, ts = max(ts, ?)
		WHERE client_id IS nullif(?,0) AND src_ip = ? AND source = ? AND domain = ? AND dst_ip = ?
		  AND proto = ? AND port = ? AND allowed = ? AND level = ? AND rule_id IS nullif(?,0)`,
		n, ms, e.ClientID, e.SrcIP, e.Source, e.Domain, e.DstIP, e.Proto, e.Port, e.Allowed, string(e.Level), e.RuleID)
	if err != nil {
		return err
	}
	if rows, _ := res.RowsAffected(); rows == 0 {
		if _, err := tx.Exec(`
			INSERT INTO events (ts, first_ts, count, client_id, src_ip, source, domain, dst_ip, proto, port, allowed, level, rule_id)
			VALUES (?, ?, ?, nullif(?,0), ?, ?, ?, ?, ?, ?, ?, ?, nullif(?,0))`,
			ms, ms, n, e.ClientID, e.SrcIP, e.Source, e.Domain, e.DstIP, e.Proto, e.Port, e.Allowed, string(e.Level), e.RuleID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EventFilter: los campos en cero no filtran.
type EventFilter struct {
	ClientID int64
	Allowed  *bool
	Text     string // subcadena en dominio o IP destino
	Since    time.Time
	Limit    int // por defecto 200
}

func (s *Store) ListEvents(f EventFilter) ([]Event, error) {
	where := "WHERE 1=1"
	var args []any
	if f.ClientID != 0 {
		where += " AND client_id = ?"
		args = append(args, f.ClientID)
	}
	if f.Allowed != nil {
		where += " AND allowed = ?"
		args = append(args, *f.Allowed)
	}
	if f.Text != "" {
		where += " AND (instr(domain, ?) > 0 OR instr(dst_ip, ?) > 0)"
		args = append(args, strings.ToLower(f.Text), f.Text)
	}
	if !f.Since.IsZero() {
		where += " AND ts >= ?"
		args = append(args, f.Since.UnixMilli())
	}
	if f.Limit <= 0 {
		f.Limit = 200
	}
	return s.queryEvents(where, args, f.Limit)
}

func (s *Store) queryEvents(where string, args []any, limit int) ([]Event, error) {
	q := `SELECT id, ts, first_ts, count, coalesce(client_id,0), src_ip, source, domain, dst_ip, proto, port, allowed, level, coalesce(rule_id,0)
	      FROM events ` + where + " ORDER BY ts DESC, id DESC LIMIT ?"
	rows, err := s.db.Query(q, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Event
	for rows.Next() {
		var e Event
		var ms, first int64
		var lvl string
		if err := rows.Scan(&e.ID, &ms, &first, &e.Count, &e.ClientID, &e.SrcIP, &e.Source, &e.Domain, &e.DstIP, &e.Proto, &e.Port, &e.Allowed, &lvl, &e.RuleID); err != nil {
			return nil, err
		}
		e.TS, e.First, e.Level = time.UnixMilli(ms), time.UnixMilli(first), policy.Level(lvl)
		out = append(out, e)
	}
	return out, rows.Err()
}

// PurgeEvents borra eventos anteriores a before (retención).
func (s *Store) PurgeEvents(before time.Time) (int64, error) {
	res, err := s.db.Exec("DELETE FROM events WHERE ts < ?", before.UnixMilli())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClearClientEvents borra todo el historial de eventos de un cliente y
// devuelve cuántos eliminó. No toca reglas ni al cliente.
func (s *Store) ClearClientEvents(clientID int64) (int64, error) {
	res, err := s.db.Exec("DELETE FROM events WHERE client_id = ?", clientID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ClientIDByIP devuelve el cliente que tiene esa IP (el visto más
// recientemente si hubiera leases viejos con la misma IP).
func (s *Store) ClientIDByIP(ip string) (int64, error) {
	var id int64
	err := s.db.QueryRow("SELECT id FROM clients WHERE ip = ? ORDER BY last_seen DESC LIMIT 1", ip).Scan(&id)
	return id, err
}

// ClientRow es un cliente con sus reglas ya cargadas.
type ClientRow struct {
	ID                int64
	MAC, IP, Hostname string
	State             State
	LastSeen          int64 // epoch segundos
	Client, Template  []policy.Rule
}

// Snapshot devuelve todos los clientes con sus reglas (de cliente y de sus
// plantillas). Es lo que necesita el firewall para sincronizarse.
func (s *Store) Snapshot() ([]ClientRow, error) {
	// Con una sola conexión no se pueden anidar consultas: se lee primero la
	// lista y recién después las reglas de cada uno.
	rows, err := s.db.Query("SELECT id, mac, ip, hostname, state, last_seen FROM clients ORDER BY id")
	if err != nil {
		return nil, err
	}
	var out []ClientRow
	for rows.Next() {
		var c ClientRow
		var st string
		if err := rows.Scan(&c.ID, &c.MAC, &c.IP, &c.Hostname, &st, &c.LastSeen); err != nil {
			rows.Close()
			return nil, err
		}
		c.State = State(st)
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()
	for i := range out {
		id := out[i].ID
		if out[i].Client, err = s.queryRules("SELECT id, action, kind, pattern, proto, port, comment FROM rules WHERE client_id = ? ORDER BY id", id); err != nil {
			return nil, err
		}
		if out[i].Template, err = s.queryRules(`
			SELECT r.id, r.action, r.kind, r.pattern, r.proto, r.port, r.comment
			FROM rules r JOIN client_templates ct ON ct.template_id = r.template_id
			WHERE ct.client_id = ? ORDER BY r.id`, id); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// PublishedRow es un puerto publicado con la IP actual de su cliente.
type PublishedRow struct {
	ID, ClientID         int64
	Proto                string
	HostPort, ClientPort uint16
	ClientIP             string
	Enabled              bool
}

func (s *Store) ListPublished() ([]PublishedRow, error) {
	rows, err := s.db.Query(`SELECT p.id, p.client_id, p.proto, p.host_port, p.client_port, c.ip, p.enabled
		FROM published_ports p JOIN clients c ON c.id = p.client_id ORDER BY p.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PublishedRow
	for rows.Next() {
		var p PublishedRow
		if err := rows.Scan(&p.ID, &p.ClientID, &p.Proto, &p.HostPort, &p.ClientPort, &p.ClientIP, &p.Enabled); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ClientByRef acepta un id numérico, una MAC o una IP.
func (s *Store) ClientByRef(ref string) (int64, error) {
	var id int64
	err := s.db.QueryRow(
		"SELECT id FROM clients WHERE CAST(id AS TEXT) = ? OR mac = lower(?) OR ip = ? ORDER BY last_seen DESC LIMIT 1",
		ref, ref, ref).Scan(&id)
	return id, err
}

func (s *Store) TemplateByName(name string) (int64, error) {
	var id int64
	err := s.db.QueryRow("SELECT id FROM templates WHERE name = ?", name).Scan(&id)
	return id, err
}

func (s *Store) AddPublished(clientID int64, proto string, hostPort, clientPort uint16) (int64, error) {
	res, err := s.db.Exec(
		"INSERT INTO published_ports (client_id, proto, client_port, host_port) VALUES (?, ?, ?, ?)",
		clientID, proto, clientPort, hostPort)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) DeletePublished(id int64) error {
	_, err := s.db.Exec("DELETE FROM published_ports WHERE id = ?", id)
	return err
}

func (s *Store) SetPublishedEnabled(id int64, on bool) error {
	_, err := s.db.Exec("UPDATE published_ports SET enabled = ? WHERE id = ?", on, id)
	return err
}

// Backup escribe una copia consistente de la base en path (VACUUM INTO: una
// instantánea transaccional, segura aunque haya escrituras en curso, a
// diferencia de copiar el archivo con su -wal). Se niega a pisar un archivo
// existente y deja el resultado con permisos 0600.
func (s *Store) Backup(path string) error {
	if _, err := os.Stat(path); err == nil {
		return fmt.Errorf("%s ya existe: no se sobrescribe un respaldo", path)
	}
	if _, err := s.db.Exec("VACUUM INTO ?", path); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}
