-- Esquema v4: trabajos de sincronización de directorios y su historial.
CREATE TABLE sync_jobs (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL UNIQUE,
  src_kind      TEXT NOT NULL CHECK (src_kind IN ('client','host')),
  src_client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE,
  src_path      TEXT NOT NULL,
  dst_kind      TEXT NOT NULL CHECK (dst_kind IN ('client','host')),
  dst_client_id INTEGER REFERENCES clients(id) ON DELETE CASCADE,
  dst_path      TEXT NOT NULL,
  excludes      TEXT NOT NULL DEFAULT '',   -- un patrón por línea
  created_at    INTEGER NOT NULL,
  CHECK ((src_kind = 'client') = (src_client_id IS NOT NULL)),
  CHECK ((dst_kind = 'client') = (dst_client_id IS NOT NULL)),
  CHECK (NOT (src_kind = 'host' AND dst_kind = 'host'))
);

CREATE TABLE sync_runs (
  id          INTEGER PRIMARY KEY,
  job_id      INTEGER NOT NULL REFERENCES sync_jobs(id) ON DELETE CASCADE,
  started_at  INTEGER NOT NULL,
  finished_at INTEGER,
  status      TEXT NOT NULL CHECK (status IN ('running','ok','errors','cancelled','failed')),
  summary     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sync_runs_job ON sync_runs(job_id, started_at);
