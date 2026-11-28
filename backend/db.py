"""Fase 3: conexión, creación del esquema y escritura en la base de datos."""
"""
Acceso a la base de datos SQLite de Atalaya.

Es el ÚNICO fichero que escribe SQL contra la base de datos. Si algún día
cambias SQLite por PostgreSQL, solo se toca este fichero (y schema.sql).
"""
import json
import sqlite3
from datetime import date, datetime, timezone
from pathlib import Path

from backend import config
from backend.sources.base import Record

SCHEMA_PATH = Path(__file__).with_name("schema.sql")   # el schema.sql de esta misma carpeta

# Columnas de source_records, en el orden en que las insertamos
COLUMNS = [
    "cve_id", "source", "source_id", "title", "description", "vendor", "product",
    "published", "cvss_score", "cvss_version", "cwes", "exploited",
    "extra_json", "raw_json", "fetched_at",
]

# INSERT con "upsert": si ya existe (cve_id, source), actualiza en vez de fallar.
# "excluded" es la fila que intentábamos insertar.
# Construimos el texto del SQL con f-strings SOLO a partir de constantes nuestras
# (COLUMNS), nunca con datos que vengan de fuera. Los VALORES van siempre con "?".
UPSERT_SQL = f"""
INSERT INTO source_records ({", ".join(COLUMNS)})
VALUES ({", ".join("?" for _ in COLUMNS)})
ON CONFLICT(cve_id, source) DO UPDATE SET
    {", ".join(f"{c} = excluded.{c}" for c in COLUMNS if c not in ("cve_id", "source"))}
"""


def now_iso() -> str:
    """Fecha y hora actuales en UTC, formato ISO. Siempre UTC para no liarse con horarios."""
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_connection(db_path: Path | None = None) -> sqlite3.Connection:
    """Abre la base de datos. Si no se indica ruta, usa la del .env.

    El parámetro db_path permite a los tests usar una base de datos temporal.
    """
    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)   # crea data/ si no existe
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row                   # filas accesibles por nombre: fila["vendor"]
    return conn


def init_db(conn: sqlite3.Connection) -> None:
    """Crea las tablas si no existen y aplica las migraciones pendientes."""
    conn.executescript(SCHEMA_PATH.read_text(encoding="utf-8"))
    migrate(conn)

# ---------------------------------------------------------------------------
# Migraciones
# Cada número es una versión del esquema. PRAGMA user_version guarda en el
# propio fichero .db por qué versión va, así cada migración se aplica UNA vez.
# Para cambiar el esquema en el futuro: añade la versión 2, 3... nunca edites una ya aplicada.
# ---------------------------------------------------------------------------
MIGRATIONS = {
    1: [
        "ALTER TABLE vulnerabilities ADD COLUMN in_euvd_exploited INTEGER NOT NULL DEFAULT 0",
        "ALTER TABLE vulnerabilities ADD COLUMN epss REAL",
        "ALTER TABLE vulnerabilities ADD COLUMN cvss_source TEXT",
        "ALTER TABLE vulnerabilities ADD COLUMN rejected INTEGER NOT NULL DEFAULT 0",
        """
        CREATE TABLE IF NOT EXISTS conflicts (
            cve_id       TEXT NOT NULL,
            field        TEXT NOT NULL,
            source_a     TEXT,
            value_a      TEXT,
            source_b     TEXT,
            value_b      TEXT,
            detected_at  TEXT NOT NULL
        )
        """,
        "CREATE INDEX IF NOT EXISTS idx_conflicts_cve ON conflicts(cve_id)",
    ],
}


def migrate(conn: sqlite3.Connection) -> None:
    current = conn.execute("PRAGMA user_version").fetchone()[0]
    for version in sorted(MIGRATIONS):
        if version <= current:
            continue                       # ya aplicada: no se repite
        # BEGIN explícito: SQLite permite meter ALTER TABLE en una transacción,
        # así una migración se aplica entera o no se aplica nada.
        conn.execute("BEGIN")
        try:
            for sql in MIGRATIONS[version]:
                conn.execute(sql)
            conn.execute(f"PRAGMA user_version = {int(version)}")
            conn.commit()
            print(f"[db] Migración {version} aplicada")
        except Exception:
            conn.rollback()
            raise


# ---------------------------------------------------------------------------
# Conversión de Record a fila de la tabla
# SQLite no entiende ni fechas, ni booleanos, ni listas, ni diccionarios de
# Python. Hay que traducirlos a texto o a número.
# ---------------------------------------------------------------------------

def _json_default(value):
    """Le dice a json.dumps cómo guardar lo que no sabe convertir (las fechas)."""
    if isinstance(value, (date, datetime)):
        return value.isoformat()
    raise TypeError(f"No se puede convertir a JSON: {type(value)}")


def _to_int(value: bool | None) -> int | None:
    """True -> 1, False -> 0, None -> None (mantiene el "no se sabe")."""
    return None if value is None else int(value)


def record_to_row(r: Record, fetched_at: str) -> tuple:
    return (
        r.cve_id,
        r.source,
        r.source_id,
        r.title,
        r.description,
        r.vendor,
        r.product,
        r.published.isoformat() if r.published else None,
        r.cvss_score,
        r.cvss_version,
        ",".join(r.cwes) if r.cwes else None,
        _to_int(r.exploited),
        json.dumps(r.extra, default=_json_default, ensure_ascii=False),
        json.dumps(r.raw, default=_json_default, ensure_ascii=False),
        fetched_at,
    )


# ---------------------------------------------------------------------------
# Escritura
# Estas funciones NO hacen commit: lo decide quien las llama con "with conn:",
# para que varias operaciones vayan juntas en una transacción.
# ---------------------------------------------------------------------------

def upsert_records(conn: sqlite3.Connection, records: list[Record]) -> int:
    """Guarda los registros de UNA fuente. Devuelve cuántos eran nuevos."""
    if not records:
        return 0

    source = records[0].source
    # Qué CVE de esta fuente teníamos ya, para contar los nuevos.
    # Un set permite comprobar "¿está?" al instante.
    existing = {
        row["cve_id"]
        for row in conn.execute("SELECT cve_id FROM source_records WHERE source = ?", (source,))
    }

    fetched_at = now_iso()
    rows = [record_to_row(r, fetched_at) for r in records]
    conn.executemany(UPSERT_SQL, rows)      # una sola llamada para todas las filas
    return sum(1 for r in records if r.cve_id not in existing)


def rebuild_vulnerabilities(conn: sqlite3.Connection) -> None:
    """Reconstruye la tabla unificada.

    Versión provisional: solo con el KEV. En la Fase 6 la sustituye merge.py.
    """
    conn.execute("DELETE FROM vulnerabilities")
    conn.execute(
        """
        INSERT INTO vulnerabilities
            (cve_id, title, description, vendor, product, published,
             cvss_score, cvss_version, cwes, exploited, in_kev, sources, updated_at)
        SELECT cve_id, title, description, vendor, product, published,
               cvss_score, cvss_version, cwes, 1, 1, 'kev', ?
        FROM source_records
        WHERE source = 'kev'
        """,
        (now_iso(),),
    )


def mark_success(conn: sqlite3.Connection, source: str, cursor: str | None = None) -> None:
    """Apunta en sync_state la última ejecución correcta de una fuente."""
    conn.execute(
        """
        INSERT INTO sync_state (source, last_success, cursor) VALUES (?, ?, ?)
        ON CONFLICT(source) DO UPDATE SET
            last_success = excluded.last_success,
            cursor = COALESCE(excluded.cursor, sync_state.cursor)
        """,
        (source, now_iso(), cursor),
    )


# ---------------------------------------------------------------------------
# Historial de ejecuciones (sync_log)
# Estas SÍ hacen commit al momento: queremos que el registro quede guardado
# aunque después falle todo lo demás.
# ---------------------------------------------------------------------------

def log_start(conn: sqlite3.Connection, source: str) -> int:
    cur = conn.execute(
        "INSERT INTO sync_log (source, started_at, status) VALUES (?, ?, 'running')",
        (source, now_iso()),
    )
    conn.commit()
    return cur.lastrowid    # el id de la fila recién creada, para cerrarla después


def log_finish(conn, log_id, *, fetched=None, new_records=None, status="ok", error=None) -> None:
    # El * obliga a pasar lo que va detrás por nombre: log_finish(conn, 1, status="error")
    conn.execute(
        """
        UPDATE sync_log
        SET finished_at = ?, fetched = ?, new_records = ?, status = ?, error = ?
        WHERE id = ?
        """,
        (now_iso(), fetched, new_records, status, error, log_id),
    )
    conn.commit()

# ---------------------------------------------------------------------------
# Lecturas que necesita la pipeline
# ---------------------------------------------------------------------------

def kev_ids(conn: sqlite3.Connection) -> list[str]:
    """Los CVE que hay en el KEV: CVE.org descargará la ficha de cada uno."""
    rows = conn.execute("SELECT cve_id FROM source_records WHERE source = 'kev' ORDER BY cve_id")
    return [row["cve_id"] for row in rows]


def get_cursor(conn: sqlite3.Connection, source: str) -> str | None:
    """El cursor guardado de una fuente, o None si nunca se ha ejecutado."""
    row = conn.execute("SELECT cursor FROM sync_state WHERE source = ?", (source,)).fetchone()
    return row["cursor"] if row else None