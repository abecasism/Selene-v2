-- Esquema v2: ajustes clave/valor (hash de la contraseña de administración,
-- clave de sesión, etc.).
CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
