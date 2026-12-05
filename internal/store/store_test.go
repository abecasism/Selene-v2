package store

import (
	"database/sql"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"selene/internal/policy"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "selene.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

var now = time.Unix(1_700_000_000, 0)

func TestMigrateIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "selene.db")
	for i := 0; i < 2; i++ {
		s, err := Open(path)
		if err != nil {
			t.Fatal(err)
		}
		s.Close()
	}
}

func TestNewClientIsPendingAndBlocked(t *testing.T) {
	s := open(t)
	id, err := s.UpsertClient("AA:BB:CC:DD:EE:01", "192.168.128.1", "dev1", now)
	if err != nil {
		t.Fatal(err)
	}
	// mismo MAC en mayúsculas/minúsculas y nueva IP: mismo cliente
	id2, _ := s.UpsertClient("aa:bb:cc:dd:ee:01", "192.168.128.2", "", now.Add(time.Minute))
	if id != id2 {
		t.Fatalf("ids distintos %d %d", id, id2)
	}
	if _, err := s.AddRule(Owner{ClientID: id}, policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "**"}, now); err != nil {
		t.Fatal(err)
	}
	p, err := s.LoadPolicy(id)
	if err != nil {
		t.Fatal(err)
	}
	// pendiente: bloquea aunque haya allow **
	if d := p.Decide(policy.Query{Domain: "example.com"}); d.Allowed || d.Level != policy.LevelDisabled {
		t.Fatalf("pendiente debe bloquear: %+v", d)
	}
	if err := s.SetState(id, StateEnabled); err != nil {
		t.Fatal(err)
	}
	p, _ = s.LoadPolicy(id)
	if d := p.Decide(policy.Query{Domain: "example.com"}); !d.Allowed {
		t.Fatalf("habilitado con allow ** debe permitir: %+v", d)
	}
	// emergencia: deshabilitar sin borrar reglas
	s.SetState(id, StateDisabled)
	p, _ = s.LoadPolicy(id)
	if d := p.Decide(policy.Query{Domain: "example.com"}); d.Allowed {
		t.Fatalf("deshabilitado debe bloquear: %+v", d)
	}
}

func TestTemplatePrecedence(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:02", "192.168.128.3", "", now)
	tp, err := s.CreateTemplate("web-dev", "")
	if err != nil {
		t.Fatal(err)
	}
	s.AssignTemplate(c, tp)
	s.AddRule(Owner{TemplateID: tp}, policy.Rule{Action: policy.Block, Kind: policy.KindDomain, Pattern: "google.com"}, now)
	s.SetState(c, StateEnabled)

	p, _ := s.LoadPolicy(c)
	if d := p.Decide(policy.Query{Domain: "google.com"}); d.Allowed || d.Level != policy.LevelTemplate {
		t.Fatalf("plantilla debe bloquear: %+v", d)
	}
	// regla del cliente gana a la de la plantilla
	s.AddRule(Owner{ClientID: c}, policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "google.com"}, now)
	p, _ = s.LoadPolicy(c)
	if d := p.Decide(policy.Query{Domain: "google.com", IP: netip.MustParseAddr("142.250.0.1")}); !d.Allowed || d.Level != policy.LevelClient {
		t.Fatalf("cliente debe ganar: %+v", d)
	}
}

func TestAddRuleValidation(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:03", "192.168.128.4", "", now)
	good := policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "a.com"}
	if _, err := s.AddRule(Owner{}, good, now); err == nil {
		t.Error("sin dueño debe fallar")
	}
	if _, err := s.AddRule(Owner{ClientID: c, TemplateID: 1}, good, now); err == nil {
		t.Error("dos dueños debe fallar")
	}
	if _, err := s.AddRule(Owner{ClientID: c}, policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "a..com"}, now); err == nil {
		t.Error("patrón inválido debe fallar")
	}
}

func TestEvents(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:04", "192.168.128.5", "", now)
	s.AddEvent(Event{TS: now, ClientID: c, SrcIP: "192.168.128.5", Source: "dns", Domain: "www.google.com", Allowed: false, Level: policy.LevelDefault})
	s.AddEvent(Event{TS: now.Add(time.Second), ClientID: c, SrcIP: "192.168.128.5", Source: "dns", Domain: "github.com", Allowed: true, Level: policy.LevelClient, RuleID: 7})

	all, err := s.ListEvents(EventFilter{ClientID: c})
	if err != nil || len(all) != 2 || all[0].Domain != "github.com" || all[0].RuleID != 7 {
		t.Fatalf("got %+v %v", all, err)
	}
	no := false
	blocked, _ := s.ListEvents(EventFilter{Allowed: &no})
	if len(blocked) != 1 || blocked[0].Domain != "www.google.com" {
		t.Fatalf("got %+v", blocked)
	}
	byText, _ := s.ListEvents(EventFilter{Text: "GOOGLE"})
	if len(byText) != 1 {
		t.Fatalf("filtro texto: %+v", byText)
	}
	n, _ := s.PurgeEvents(now.Add(500 * time.Millisecond))
	if n != 1 {
		t.Fatalf("purga: %d", n)
	}
}

func TestSyncJobsAndRuns(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:09", "192.168.128.9", "dev", now)
	job := SyncJob{Name: "j", Src: SyncEndpoint{Kind: "client", ClientID: c, Path: "/a"}, Dst: SyncEndpoint{Kind: "host", Path: "b"}, Excludes: "*.log"}
	id, err := s.CreateSyncJob(job, now)
	if err != nil {
		t.Fatal(err)
	}
	got, err := s.GetSyncJob(id)
	if err != nil || got.Src.ClientID != c || got.Dst.Kind != "host" || got.Dst.ClientID != 0 || got.Excludes != "*.log" {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := s.CreateSyncJob(job, now); err == nil {
		t.Error("el nombre debe ser único")
	}
	// la base misma rechaza combinaciones inválidas
	for name, j := range map[string]SyncJob{
		"host a host":      {Name: "x1", Src: SyncEndpoint{Kind: "host", Path: "a"}, Dst: SyncEndpoint{Kind: "host", Path: "b"}},
		"cliente sin id":   {Name: "x2", Src: SyncEndpoint{Kind: "client", Path: "/a"}, Dst: SyncEndpoint{Kind: "host", Path: "b"}},
		"host con cliente": {Name: "x3", Src: SyncEndpoint{Kind: "host", ClientID: c, Path: "a"}, Dst: SyncEndpoint{Kind: "client", ClientID: c, Path: "/b"}},
		"tipo desconocido": {Name: "x4", Src: SyncEndpoint{Kind: "nube", Path: "a"}, Dst: SyncEndpoint{Kind: "host", Path: "b"}},
	} {
		if _, err := s.CreateSyncJob(j, now); err == nil {
			t.Errorf("%s: debe rechazarse", name)
		}
	}

	r1, _ := s.StartSyncRun(id, now)
	r2, _ := s.StartSyncRun(id, now.Add(time.Minute))
	s.FinishSyncRun(r1, "ok", "3 copiados", now.Add(time.Second))
	n, err := s.FailStaleRuns(now.Add(time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("solo la que seguía en curso es huérfana: %d %v", n, err)
	}
	runs, _ := s.ListSyncRuns(id, 10)
	if len(runs) != 2 || runs[0].ID != r2 || runs[0].Status != "failed" || runs[1].Status != "ok" || runs[1].Summary != "3 copiados" {
		t.Fatalf("%+v", runs)
	}
	if !strings.Contains(runs[0].Summary, "reinicio") {
		t.Errorf("debe explicar por qué: %q", runs[0].Summary)
	}
	if r, _ := s.GetSyncRun(r1); r.Finished.IsZero() {
		t.Error("una terminada tiene fecha de fin")
	}

	// borrar el cliente borra sus trabajos y su historial
	if err := s.DeleteClient(c); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetSyncJob(id); err == nil {
		t.Fatal("al borrar el cliente se borran sus trabajos")
	}
	if rs, _ := s.ListSyncRuns(id, 10); len(rs) != 0 {
		t.Fatalf("y su historial: %+v", rs)
	}
}

func TestEventsAreAggregatedWithCounter(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:0a", "192.168.128.10", "dev", now)
	blocked := Event{TS: now, ClientID: c, SrcIP: "192.168.128.10", Source: "conn", DstIP: "8.8.8.8", Proto: "udp", Port: 53, Level: policy.LevelDefault}

	for i := 0; i < 5; i++ { // el mismo intento, cinco veces
		e := blocked
		e.TS = now.Add(time.Duration(i) * time.Minute)
		if err := s.AddEvent(e); err != nil {
			t.Fatal(err)
		}
	}
	evs, _ := s.ListEvents(EventFilter{})
	if len(evs) != 1 || evs[0].Count != 5 {
		t.Fatalf("debe ser una fila con contador 5: %+v", evs)
	}
	if !evs[0].First.Equal(now) || !evs[0].TS.Equal(now.Add(4*time.Minute)) {
		t.Errorf("primera %v y última %v", evs[0].First, evs[0].TS)
	}

	// un evento antiguo que llega tarde no hace retroceder la "última vez"
	old := blocked
	old.TS = now.Add(-time.Hour)
	s.AddEvent(old)
	evs, _ = s.ListEvents(EventFilter{})
	if evs[0].Count != 6 || !evs[0].TS.Equal(now.Add(4*time.Minute)) {
		t.Errorf("la última vez no debe retroceder: %+v", evs[0])
	}

	// cualquier diferencia en la clave abre otra fila
	for name, mod := range map[string]func(*Event){
		"otro puerto":    func(e *Event) { e.Port = 443 },
		"otro destino":   func(e *Event) { e.DstIP = "4.4.4.4" },
		"otro protocolo": func(e *Event) { e.Proto = "tcp" },
		"permitido":      func(e *Event) { e.Allowed = true },
		"otro nivel":     func(e *Event) { e.Level = policy.LevelClient },
		"otra regla":     func(e *Event) { e.Allowed, e.Level, e.RuleID = true, policy.LevelClient, 7 },
		"otro dominio":   func(e *Event) { e.Domain = "x.com" },
		"otro tipo":      func(e *Event) { e.Source = "dns" },
		"otro cliente":   func(e *Event) { e.ClientID = 0 },
		"otra IP origen": func(e *Event) { e.SrcIP = "192.168.128.99" },
	} {
		before, _ := s.ListEvents(EventFilter{Limit: 1000})
		e := blocked
		mod(&e)
		s.AddEvent(e)
		after, _ := s.ListEvents(EventFilter{Limit: 1000})
		if len(after) != len(before)+1 {
			t.Errorf("%s: debe crear una fila nueva (%d -> %d)", name, len(before), len(after))
		}
	}
}

func TestAggregationWithNullClientAndRule(t *testing.T) {
	// client_id y rule_id NULL son lo habitual (cliente borrado, sin regla): deben agregarse igual.
	s := open(t)
	e := Event{TS: now, SrcIP: "1.2.3.4", Source: "dns", Domain: "x.com", Level: policy.LevelDefault}
	for i := 0; i < 4; i++ {
		s.AddEvent(e)
	}
	evs, _ := s.ListEvents(EventFilter{})
	if len(evs) != 1 || evs[0].Count != 4 || evs[0].ClientID != 0 || evs[0].RuleID != 0 {
		t.Fatalf("%+v", evs)
	}
	// un Count explícito suma de a varios
	e.Count = 10
	s.AddEvent(e)
	if evs, _ = s.ListEvents(EventFilter{}); evs[0].Count != 14 {
		t.Fatalf("%+v", evs[0])
	}
}

func TestPurgeUsesLastSeenSoActiveEventsSurvive(t *testing.T) {
	s := open(t)
	e := Event{TS: now, SrcIP: "1.1.1.1", Source: "dns", Domain: "viejo-pero-activo.com", Level: policy.LevelDefault}
	s.AddEvent(e)
	e.TS = now.Add(48 * time.Hour) // sigue ocurriendo
	s.AddEvent(e)
	s.AddEvent(Event{TS: now, SrcIP: "1.1.1.1", Source: "dns", Domain: "muerto.com", Level: policy.LevelDefault})
	n, _ := s.PurgeEvents(now.Add(24 * time.Hour))
	evs, _ := s.ListEvents(EventFilter{})
	if n != 1 || len(evs) != 1 || evs[0].Domain != "viejo-pero-activo.com" || evs[0].Count != 2 {
		t.Fatalf("purgados %d, quedan %+v", n, evs)
	}
}

func TestMigrationV5CollapsesExistingEvents(t *testing.T) {
	path := filepath.Join(t.TempDir(), "old.db")
	raw, err := sql.Open("sqlite", "file:"+path+"?_pragma=foreign_keys(1)")
	if err != nil {
		t.Fatal(err)
	}
	// una base en la versión 4, con eventos repetidos como los que dejó el registro anterior
	for _, m := range []string{schemaV1, schemaV2, schemaV3, schemaV4} {
		if _, err := raw.Exec(m); err != nil {
			t.Fatal(err)
		}
	}
	raw.Exec("PRAGMA user_version = 4")
	raw.Exec(`INSERT INTO clients (id, mac, ip, first_seen, last_seen) VALUES (1, 'aa', '192.168.128.1', 0, 0)`)
	ins := `INSERT INTO events (ts, client_id, src_ip, source, domain, dst_ip, proto, port, allowed, level, rule_id)
	        VALUES (?, ?, '192.168.128.1', ?, ?, ?, ?, ?, ?, ?, ?)`
	for i := 0; i < 6; i++ { // 6 veces el mismo bloqueo, sin regla (rule_id NULL)
		raw.Exec(ins, 1000+i, 1, "conn", "", "8.8.8.8", "udp", 53, 0, "default", nil)
	}
	for i := 0; i < 3; i++ { // 3 veces el mismo permitido con regla
		raw.Exec(ins, 2000+i, 1, "dns", "example.com", "93.184.216.34", "", 0, 1, "client", 7)
	}
	raw.Exec(ins, 3000, nil, "dns", "huerfano.com", "", "", 0, 0, "default", nil) // cliente NULL
	raw.Exec(ins, 3001, nil, "dns", "huerfano.com", "", "", 0, 0, "default", nil)
	raw.Close()

	s, err := Open(path) // aplica la migración 5
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	evs, err := s.ListEvents(EventFilter{Limit: 100})
	if err != nil || len(evs) != 3 {
		t.Fatalf("debe colapsar 11 filas en 3: %d %v", len(evs), err)
	}
	by := map[string]Event{}
	for _, e := range evs {
		by[e.Domain+"|"+e.DstIP] = e
	}
	if e := by["|8.8.8.8"]; e.Count != 6 || e.First.UnixMilli() != 1000 || e.TS.UnixMilli() != 1005 {
		t.Errorf("bloqueo: %+v", e)
	}
	if e := by["example.com|93.184.216.34"]; e.Count != 3 || e.RuleID != 7 || !e.Allowed {
		t.Errorf("permitido: %+v", e)
	}
	if e := by["huerfano.com|"]; e.Count != 2 || e.ClientID != 0 {
		t.Errorf("huérfano (NULL): %+v", e)
	}
	// y a partir de ahí se sigue agregando sobre lo migrado
	s.AddEvent(Event{TS: time.UnixMilli(9000), ClientID: 1, SrcIP: "192.168.128.1", Source: "conn", DstIP: "8.8.8.8", Proto: "udp", Port: 53, Level: policy.LevelDefault})
	if e, _ := s.ListEvents(EventFilter{Text: "8.8.8.8"}); len(e) != 1 || e[0].Count != 7 {
		t.Fatalf("debe seguir agregando: %+v", e)
	}
	var v int
	s.db.QueryRow("PRAGMA user_version").Scan(&v)
	if v != 5 {
		t.Fatalf("user_version = %d", v)
	}
}

func TestBackupIsConsistentAndRestorable(t *testing.T) {
	s := open(t)
	c, _ := s.UpsertClient("aa:bb:cc:dd:ee:0b", "192.168.128.11", "dev", now)
	s.SetState(c, StateEnabled)
	s.AddRule(Owner{ClientID: c}, policy.Rule{Action: policy.Allow, Kind: policy.KindDomain, Pattern: "**"}, now)
	tp, _ := s.CreateTemplate("web", "")
	s.AssignTemplate(c, tp)
	s.AddEvent(Event{TS: now, ClientID: c, SrcIP: "192.168.128.11", Source: "dns", Domain: "x.com", Level: policy.LevelDefault, Count: 7})
	s.SetSetting("session_key", "abc")

	dst := filepath.Join(t.TempDir(), "respaldo.db")
	if err := s.Backup(dst); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(dst); fi.Mode().Perm() != 0o600 {
		t.Errorf("el respaldo contiene secretos: debe ser 0600, es %v", fi.Mode().Perm())
	}
	if err := s.Backup(dst); err == nil {
		t.Error("no debe sobrescribir un respaldo existente")
	}
	// cambios posteriores no afectan al respaldo
	s.DeleteTemplate(tp)

	r, err := Open(dst) // se abre y migra como cualquier base
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	rows, _ := r.Snapshot()
	if len(rows) != 1 || rows[0].State != StateEnabled || len(rows[0].Client) != 1 || len(rows[0].Template) != 0 {
		t.Fatalf("clientes: %+v", rows)
	}
	if ts, _ := r.ListTemplates(); len(ts) != 1 || ts[0].Name != "web" {
		t.Errorf("la plantilla borrada después debe seguir en el respaldo: %+v", ts)
	}
	if evs, _ := r.ListEvents(EventFilter{}); len(evs) != 1 || evs[0].Count != 7 {
		t.Errorf("eventos: %+v", evs)
	}
	if v, ok, _ := r.Setting("session_key"); !ok || v != "abc" {
		t.Error("los ajustes (contraseña, clave de sesión) deben estar en el respaldo")
	}
}
