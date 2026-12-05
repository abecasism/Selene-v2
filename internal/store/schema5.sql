-- Esquema v5: eventos agregados con contador. Un evento repetido (mismo
-- cliente, origen, destino, resultado y regla) es una sola fila que recuerda
-- cuántas veces ocurrió y cuándo fue la primera y la última.
ALTER TABLE events RENAME TO events_old;
DROP INDEX events_ts;
DROP INDEX events_client;

CREATE TABLE events (
  id        INTEGER PRIMARY KEY,
  ts        INTEGER NOT NULL,                 -- última vez, epoch milisegundos
  first_ts  INTEGER NOT NULL,                 -- primera vez
  count     INTEGER NOT NULL DEFAULT 1 CHECK (count >= 1),
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  src_ip    TEXT NOT NULL,
  source    TEXT NOT NULL CHECK (source IN ('dns','conn','sni')),
  domain    TEXT NOT NULL DEFAULT '',
  dst_ip    TEXT NOT NULL DEFAULT '',
  proto     TEXT NOT NULL DEFAULT '',
  port      INTEGER NOT NULL DEFAULT 0,
  allowed   INTEGER NOT NULL CHECK (allowed IN (0,1)),
  level     TEXT NOT NULL CHECK (level IN ('disabled','client','template','default')),
  rule_id   INTEGER                           -- sin FK: la regla puede borrarse
);

-- Se colapsa lo ya registrado (GROUP BY trata los NULL como iguales).
INSERT INTO events (ts, first_ts, count, client_id, src_ip, source, domain, dst_ip, proto, port, allowed, level, rule_id)
SELECT max(ts), min(ts), count(*), client_id, src_ip, source, domain, dst_ip, proto, port, allowed, level, rule_id
FROM events_old
GROUP BY client_id, src_ip, source, domain, dst_ip, proto, port, allowed, level, rule_id
ORDER BY max(ts);

DROP TABLE events_old;
CREATE INDEX events_ts     ON events(ts);
CREATE INDEX events_client ON events(client_id, ts);
-- Búsqueda de la fila a incrementar al registrar un evento.
CREATE INDEX events_key    ON events(client_id, source, domain, dst_ip, port, allowed);
