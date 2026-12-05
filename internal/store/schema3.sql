-- Esquema v3: acceso SSH a los clientes (usuario y puerto recordados, y la
-- clave del host fijada la primera vez que se confirma).
CREATE TABLE client_ssh (
  client_id INTEGER PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
  user      TEXT NOT NULL DEFAULT '',
  port      INTEGER NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
  host_key  TEXT NOT NULL DEFAULT ''   -- línea authorized_keys de la clave del host
);
