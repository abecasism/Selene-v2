-- Esquema v1 de Selene. Se aplica con PRAGMA user_version (ver migrate).
CREATE TABLE clients (
  id         INTEGER PRIMARY KEY,
  mac        TEXT NOT NULL UNIQUE,            -- minúsculas, "aa:bb:cc:dd:ee:ff"
  ip         TEXT NOT NULL,
  hostname   TEXT NOT NULL DEFAULT '',
  state      TEXT NOT NULL DEFAULT 'pending'
             CHECK (state IN ('pending','enabled','disabled')),
  first_seen INTEGER NOT NULL,                -- epoch segundos
  last_seen  INTEGER NOT NULL
);
CREATE INDEX clients_ip ON clients(ip);

CREATE TABLE templates (
  id      INTEGER PRIMARY KEY,
  name    TEXT NOT NULL UNIQUE,
  comment TEXT NOT NULL DEFAULT ''
);

CREATE TABLE client_templates (
  client_id   INTEGER NOT NULL REFERENCES clients(id)   ON DELETE CASCADE,
  template_id INTEGER NOT NULL REFERENCES templates(id) ON DELETE CASCADE,
  PRIMARY KEY (client_id, template_id)
);

-- Una regla pertenece a un cliente o a una plantilla, nunca a ambos.
CREATE TABLE rules (
  id          INTEGER PRIMARY KEY,
  client_id   INTEGER REFERENCES clients(id)   ON DELETE CASCADE,
  template_id INTEGER REFERENCES templates(id) ON DELETE CASCADE,
  action      TEXT NOT NULL CHECK (action IN ('allow','block')),
  kind        TEXT NOT NULL CHECK (kind IN ('domain','ip','cidr')),
  pattern     TEXT NOT NULL,
  proto       TEXT NOT NULL DEFAULT '' CHECK (proto IN ('','tcp','udp')),
  port        INTEGER NOT NULL DEFAULT 0 CHECK (port BETWEEN 0 AND 65535),
  comment     TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL,
  CHECK ((client_id IS NULL) <> (template_id IS NULL)),
  CHECK (port = 0 OR proto <> '')
);
CREATE INDEX rules_client   ON rules(client_id);
CREATE INDEX rules_template ON rules(template_id);

-- Registro de actividad. client_id puede quedar NULL si el cliente se borra,
-- por eso se guardan también mac e ip del momento.
CREATE TABLE events (
  id        INTEGER PRIMARY KEY,
  ts        INTEGER NOT NULL,                 -- epoch milisegundos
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
CREATE INDEX events_ts     ON events(ts);
CREATE INDEX events_client ON events(client_id, ts);

-- Equivalente a "docker -p": puerto del cliente expuesto en NIC3 de Macgtw.
CREATE TABLE published_ports (
  id          INTEGER PRIMARY KEY,
  client_id   INTEGER NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  proto       TEXT NOT NULL CHECK (proto IN ('tcp','udp')),
  client_port INTEGER NOT NULL CHECK (client_port BETWEEN 1 AND 65535),
  host_port   INTEGER NOT NULL CHECK (host_port   BETWEEN 1 AND 65535),
  enabled     INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0,1)),
  UNIQUE (proto, host_port)
);
