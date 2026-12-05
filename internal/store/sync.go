package store

import (
	"database/sql"
	"time"
)

// SyncEndpoint es un extremo de una sincronización: un directorio de un
// cliente (ruta absoluta) o de la carpeta compartida con el host (relativa).
type SyncEndpoint struct {
	Kind     string // "client" | "host"
	ClientID int64  // solo si Kind == "client"
	Path     string
}

type SyncJob struct {
	ID        int64
	Name      string
	Src, Dst  SyncEndpoint
	Excludes  string // un patrón por línea
	CreatedAt time.Time
}

type SyncRun struct {
	ID, JobID int64
	Started   time.Time
	Finished  time.Time // cero si sigue en curso
	Status    string    // running | ok | errors | cancelled | failed
	Summary   string
}

const jobCols = "id, name, src_kind, coalesce(src_client_id,0), src_path, dst_kind, coalesce(dst_client_id,0), dst_path, excludes, created_at"

func scanJob(sc interface{ Scan(...any) error }) (SyncJob, error) {
	var j SyncJob
	var ts int64
	err := sc.Scan(&j.ID, &j.Name, &j.Src.Kind, &j.Src.ClientID, &j.Src.Path, &j.Dst.Kind, &j.Dst.ClientID, &j.Dst.Path, &j.Excludes, &ts)
	j.CreatedAt = time.Unix(ts, 0)
	return j, err
}

func (s *Store) CreateSyncJob(j SyncJob, now time.Time) (int64, error) {
	res, err := s.db.Exec(`INSERT INTO sync_jobs
		(name, src_kind, src_client_id, src_path, dst_kind, dst_client_id, dst_path, excludes, created_at)
		VALUES (?, ?, nullif(?,0), ?, ?, nullif(?,0), ?, ?, ?)`,
		j.Name, j.Src.Kind, j.Src.ClientID, j.Src.Path, j.Dst.Kind, j.Dst.ClientID, j.Dst.Path, j.Excludes, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) GetSyncJob(id int64) (SyncJob, error) {
	return scanJob(s.db.QueryRow("SELECT "+jobCols+" FROM sync_jobs WHERE id = ?", id))
}

func (s *Store) ListSyncJobs() ([]SyncJob, error) {
	rows, err := s.db.Query("SELECT " + jobCols + " FROM sync_jobs ORDER BY name")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncJob
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

func (s *Store) DeleteSyncJob(id int64) error {
	_, err := s.db.Exec("DELETE FROM sync_jobs WHERE id = ?", id)
	return err
}

func (s *Store) StartSyncRun(jobID int64, now time.Time) (int64, error) {
	res, err := s.db.Exec("INSERT INTO sync_runs (job_id, started_at, status) VALUES (?, ?, 'running')", jobID, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) FinishSyncRun(id int64, status, summary string, now time.Time) error {
	_, err := s.db.Exec("UPDATE sync_runs SET status = ?, summary = ?, finished_at = ? WHERE id = ?", status, summary, now.Unix(), id)
	return err
}

func (s *Store) GetSyncRun(id int64) (SyncRun, error) {
	return scanRun(s.db.QueryRow("SELECT id, job_id, started_at, coalesce(finished_at,0), status, summary FROM sync_runs WHERE id = ?", id))
}

func scanRun(sc interface{ Scan(...any) error }) (SyncRun, error) {
	var r SyncRun
	var st, fin int64
	err := sc.Scan(&r.ID, &r.JobID, &st, &fin, &r.Status, &r.Summary)
	r.Started = time.Unix(st, 0)
	if fin != 0 {
		r.Finished = time.Unix(fin, 0)
	}
	return r, err
}

// ListSyncRuns devuelve las últimas ejecuciones de un trabajo, la más nueva primero.
func (s *Store) ListSyncRuns(jobID int64, limit int) ([]SyncRun, error) {
	rows, err := s.db.Query(`SELECT id, job_id, started_at, coalesce(finished_at,0), status, summary
		FROM sync_runs WHERE job_id = ? ORDER BY id DESC LIMIT ?`, jobID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncRun
	for rows.Next() {
		r, err := scanRun(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// FailStaleRuns marca como fallidas las ejecuciones que quedaron "en curso"
// por un reinicio: ya no hay quien las esté ejecutando.
func (s *Store) FailStaleRuns(now time.Time) (int64, error) {
	res, err := s.db.Exec(`UPDATE sync_runs SET status = 'failed', finished_at = ?,
		summary = 'interrumpida por un reinicio de Selene' WHERE status = 'running'`, now.Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

var _ = sql.ErrNoRows
