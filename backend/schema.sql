-- Fase 3: esquema de la base de datos
-- =========================================================================
-- Esquema de la base de datos de Atalaya
-- "IF NOT EXISTS" permite ejecutar este fichero muchas veces sin error:
-- si la tabla ya existe, no hace nada.
-- =========================================================================

-- Lo que dijo CADA fuente sobre CADA CVE.
-- Clave primaria compuesta: un CVE puede estar una vez por fuente.
CREATE TABLE IF NOT EXISTS source_records (
    cve_id        TEXT NOT NULL,
    source        TEXT NOT NULL,        -- kev | cveorg | euvd
    source_id     TEXT NOT NULL,        -- CVE-... o EUVD-...
    title         TEXT,
    description   TEXT,
    vendor        TEXT,
    product       TEXT,
    published     TEXT,                 -- fecha ISO: AAAA-MM-DD
    cvss_score    REAL,
    cvss_version  TEXT,
    cwes          TEXT,                 -- "CWE-79,CWE-89"
    exploited     INTEGER,              -- 1, 0 o NULL (la fuente no lo dice)
    extra_json    TEXT,                 -- lo propio de cada fuente, en JSON
    raw_json      TEXT,                 -- el registro original, en JSON
    fetched_at    TEXT NOT NULL,        -- cuándo lo descargamos (UTC)
    PRIMARY KEY (cve_id, source)
);

-- La versión UNIFICADA: una fila por CVE.
-- En esta fase sale solo del KEV; en la Fase 6 combinará las tres fuentes.
CREATE TABLE IF NOT EXISTS vulnerabilities (
    cve_id        TEXT PRIMARY KEY,
    title         TEXT,
    description   TEXT,
    vendor        TEXT,
    product       TEXT,
    published     TEXT,
    cvss_score    REAL,
    cvss_version  TEXT,
    cwes          TEXT,
    exploited     INTEGER NOT NULL DEFAULT 0,
    in_kev        INTEGER NOT NULL DEFAULT 0,
    sources       TEXT,                 -- "kev,cveorg,euvd"
    updated_at    TEXT NOT NULL
);

-- Hasta dónde ha llegado cada fuente (las fases 4 y 5 guardarán aquí su cursor)
CREATE TABLE IF NOT EXISTS sync_state (
    source        TEXT PRIMARY KEY,
    last_success  TEXT,
    cursor        TEXT
);

-- Historial: una fila por cada vez que se ejecuta una fuente
CREATE TABLE IF NOT EXISTS sync_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    source        TEXT NOT NULL,
    started_at    TEXT NOT NULL,
    finished_at   TEXT,
    fetched       INTEGER,
    new_records   INTEGER,
    status        TEXT,                 -- running | ok | error
    error         TEXT
);

-- Índices: aceleran las búsquedas por estas columnas.
-- Sin índice, SQLite lee la tabla entera (SCAN); con índice, va directo (SEARCH).
CREATE INDEX IF NOT EXISTS idx_source_records_source ON source_records(source);
CREATE INDEX IF NOT EXISTS idx_vulns_vendor ON vulnerabilities(vendor);
CREATE INDEX IF NOT EXISTS idx_vulns_published ON vulnerabilities(published);