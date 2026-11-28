"""
API de Atalaya con Flask. Solo lectura: todas las rutas son GET.

Además de la API, Flask sirve el panel web (la carpeta frontend/), así que
panel y API viven en la MISMA dirección y el navegador no pone pegas de CORS.

Arrancar en local:
    flask --app backend.app run --debug
y abrir http://127.0.0.1:5000/
"""
import json
from datetime import date

from flask import Flask, abort, g, jsonify, request

from backend import config, db
from backend.sources.base import CVE_RE

FRONTEND_DIR = config.BASE_DIR / "frontend"

# static_folder: la carpeta de ficheros que Flask sirve tal cual (HTML, CSS, JS).
# static_url_path="": se sirven desde la raíz (/css/styles.css), no desde /static/.
app = Flask(__name__, static_folder=str(FRONTEND_DIR), static_url_path="")
app.json.ensure_ascii = False      # tildes y eñes legibles en el JSON
app.json.sort_keys = False         # respeta el orden de los campos

DEFAULT_LIMIT = 25
MAX_LIMIT = 200

# ORDER BY no admite "?": los nombres de columna no pueden ir como parámetro.
# Solución: una LISTA BLANCA. El usuario elige una clave; el SQL lo decides tú.
SORTS = {
    "recent": "published DESC",
    "cvss": "cvss_score DESC",
    "epss": "epss DESC",
    "cve": "cve_id DESC",
}

# Lo mismo para el campo de fecha de /api/stats/by-month
MONTH_QUERIES = {
    "published": """
        SELECT strftime('%Y-%m', published) AS month, COUNT(*) AS count
        FROM vulnerabilities
        WHERE rejected = 0 AND published >= date('now', ?)
        GROUP BY month ORDER BY month
    """,
    "kev_added": """
        SELECT strftime('%Y-%m', json_extract(extra_json, '$.date_added')) AS month, COUNT(*) AS count
        FROM source_records
        WHERE source = 'kev' AND json_extract(extra_json, '$.date_added') >= date('now', ?)
        GROUP BY month ORDER BY month
    """,
}

# Columnas que en SQLite son 0/1 y en JSON queremos como true/false
BOOL_COLUMNS = {"exploited", "in_kev", "in_euvd_exploited", "rejected"}

# Columnas del listado (la ficha completa va en /api/vulns/<id>).
# Son las mismas que exporta export.py: así el panel recibe lo mismo con o sin API.
LIST_COLUMNS = (
    "cve_id, title, vendor, product, published, cvss_score, cvss_version, "
    "epss, exploited, in_kev, in_euvd_exploited, sources"
)


# ---------------------------------------------------------------------------
# Conexión: una por petición
# "g" es un almacén que Flask crea para CADA petición y borra al terminarla.
# ---------------------------------------------------------------------------

def get_db():
    if "db" not in g:
        # app.config["DB_PATH"] permite que los tests usen una base de datos temporal
        g.db = db.get_connection(app.config.get("DB_PATH"))
    return g.db


@app.teardown_appcontext
def close_db(exception):
    """Flask llama a esto al acabar cada petición, haya ido bien o mal."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# ---------------------------------------------------------------------------
# Lectura y validación de parámetros (?nombre=valor)
# abort(400, ...) corta la petición y devuelve un error 400 al cliente.
# ---------------------------------------------------------------------------

def int_param(name, default, minimum=0, maximum=None):
    raw = request.args.get(name, "")
    if raw == "":
        return default
    try:
        value = int(raw)
    except ValueError:
        abort(400, description=f"'{name}' debe ser un número entero")
    if value < minimum:
        abort(400, description=f"'{name}' no puede ser menor que {minimum}")
    # Si se pasa del máximo, lo ajustamos en vez de dar error
    return min(value, maximum) if maximum is not None else value


def float_param(name):
    raw = request.args.get(name, "")
    if raw == "":
        return None
    try:
        return float(raw)
    except ValueError:
        abort(400, description=f"'{name}' debe ser un número")


def bool_param(name):
    raw = request.args.get(name, "").lower()
    if raw == "":
        return None
    if raw in ("1", "true"):
        return True
    if raw in ("0", "false"):
        return False
    abort(400, description=f"'{name}' debe ser 1, 0, true o false")


def date_param(name):
    raw = request.args.get(name, "")
    if raw == "":
        return None
    try:
        return date.fromisoformat(raw).isoformat()
    except ValueError:
        abort(400, description=f"'{name}' debe tener formato AAAA-MM-DD")


def row_to_dict(row) -> dict:
    """Fila de SQLite a diccionario, con los 0/1 convertidos a true/false."""
    data = dict(row)
    for column in BOOL_COLUMNS & data.keys():      # & = columnas que están en los dos
        if data[column] is not None:
            data[column] = bool(data[column])
    return data


# ---------------------------------------------------------------------------
# Errores: siempre en JSON y con el mismo formato
# ---------------------------------------------------------------------------

@app.errorhandler(400)
def bad_request(error):
    return jsonify(error=error.description), 400


@app.errorhandler(404)
def not_found(error):
    return jsonify(error="no encontrado"), 404


@app.errorhandler(500)
def server_error(error):
    return jsonify(error="error interno"), 500


# ---------------------------------------------------------------------------
# El panel web
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    """La raíz devuelve el panel; el resto (CSS, JS) lo sirve static_folder."""
    return app.send_static_file("index.html")


# ---------------------------------------------------------------------------
# Rutas de la API
# ---------------------------------------------------------------------------

@app.get("/api/health")
def health():
    return jsonify(status="ok")


@app.get("/api/stats/summary")
def stats_summary():
    conn = get_db()
    row = conn.execute(
        """
        SELECT COUNT(*)                                   AS total,
               SUM(exploited)                             AS exploited,
               SUM(in_kev)                                AS in_kev,
               SUM(in_euvd_exploited)                     AS in_euvd,
               SUM(in_kev = 1 AND in_euvd_exploited = 1)  AS in_both,
               SUM(in_kev = 0 AND in_euvd_exploited = 1)  AS only_euvd,
               SUM(exploited = 1 AND cvss_score >= 9)     AS exploited_critical
        FROM vulnerabilities
        WHERE rejected = 0
        """
    ).fetchone()
    rejected = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE rejected = 1").fetchone()[0]
    # Los datos son tan recientes como la última sincronización correcta
    generated_at = conn.execute("SELECT MAX(last_success) FROM sync_state").fetchone()[0]
    return jsonify({**dict(row), "rejected_hidden": rejected, "generated_at": generated_at})


@app.get("/api/stats/sources")
def stats_sources():
    rows = get_db().execute(
        """
        SELECT sources, COUNT(*) AS count
        FROM vulnerabilities
        WHERE rejected = 0
        GROUP BY sources
        ORDER BY count DESC
        """
    )
    return jsonify([dict(r) for r in rows])


@app.get("/api/stats/vendors")
def stats_vendors():
    top = int_param("top", default=12, minimum=1, maximum=50)
    exploited = bool_param("exploited")

    sql = "SELECT vendor, COUNT(*) AS count FROM vulnerabilities WHERE rejected = 0 AND vendor IS NOT NULL"
    params = []
    if exploited is not None:
        sql += " AND exploited = ?"
        params.append(int(exploited))
    sql += " GROUP BY vendor ORDER BY count DESC LIMIT ?"
    params.append(top)

    return jsonify([dict(r) for r in get_db().execute(sql, params)])


@app.get("/api/stats/by-month")
def stats_by_month():
    field = request.args.get("field", "kev_added")
    if field not in MONTH_QUERIES:
        abort(400, description=f"'field' debe ser uno de: {', '.join(MONTH_QUERIES)}")
    months = int_param("months", default=24, minimum=1, maximum=240)
    # date('now', '-24 months'): SQLite calcula la fecha de hace N meses
    rows = get_db().execute(MONTH_QUERIES[field], (f"-{months} months",))
    return jsonify([dict(r) for r in rows])


@app.get("/api/vulns")
def list_vulns():
    limit = int_param("limit", default=DEFAULT_LIMIT, minimum=1, maximum=MAX_LIMIT)
    offset = int_param("offset", default=0, minimum=0)
    sort = request.args.get("sort", "recent")
    if sort not in SORTS:
        abort(400, description=f"'sort' debe ser uno de: {', '.join(SORTS)}")

    # WHERE dinámico: dos listas que crecen a la par.
    # conditions lleva el SQL con "?"; params lleva los valores. NUNCA se mezclan.
    conditions, params = [], []

    if not bool_param("include_rejected"):
        conditions.append("rejected = 0")

    text = request.args.get("q", "").strip()
    if text:
        # En LIKE, "%" y "_" son comodines. Si el usuario escribe "%", sin escapar
        # coincidiría con TODO. Los escapamos para que se busquen literalmente.
        escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        pattern = f"%{escaped}%"
        searchable = ("cve_id", "title", "vendor", "product")   # los mismos campos que el modo estático
        conditions.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in searchable) + ")")
        params += [pattern] * len(searchable)

    vendor = request.args.get("vendor", "").strip()
    if vendor:
        conditions.append("vendor = ? COLLATE NOCASE")     # sin distinguir mayúsculas
        params.append(vendor)

    for name, column in (("exploited", "exploited"), ("in_kev", "in_kev"), ("in_euvd", "in_euvd_exploited")):
        value = bool_param(name)
        if value is not None:
            conditions.append(f"{column} = ?")            # column sale de NUESTRA tupla, no del usuario
            params.append(int(value))

    min_cvss = float_param("min_cvss")
    if min_cvss is not None:
        conditions.append("cvss_score >= ?")
        params.append(min_cvss)

    min_epss = float_param("min_epss")
    if min_epss is not None:
        conditions.append("epss >= ?")
        params.append(min_epss)

    date_from, date_to = date_param("from"), date_param("to")
    if date_from:
        conditions.append("published >= ?")
        params.append(date_from)
    if date_to:
        conditions.append("published <= ?")
        params.append(date_to)

    where = f"WHERE {' AND '.join(conditions)}" if conditions else ""
    conn = get_db()

    # Dos consultas: el total (para la paginación) y la página pedida
    total = conn.execute(f"SELECT COUNT(*) FROM vulnerabilities {where}", params).fetchone()[0]
    rows = conn.execute(
        f"SELECT {LIST_COLUMNS} FROM vulnerabilities {where} "
        f"ORDER BY {SORTS[sort]}, cve_id DESC LIMIT ? OFFSET ?",
        params + [limit, offset],
    )
    return jsonify(
        total=total, limit=limit, offset=offset, sort=sort,
        items=[row_to_dict(r) for r in rows],
    )


@app.get("/api/vulns/<cve_id>")
def get_vuln(cve_id):
    cve_id = cve_id.upper()
    # Validamos ANTES de consultar: un ID con formato imposible no llega a la base de datos
    if not CVE_RE.match(cve_id):
        abort(400, description="identificador CVE con formato inválido")

    conn = get_db()
    vuln = conn.execute("SELECT * FROM vulnerabilities WHERE cve_id = ?", (cve_id,)).fetchone()
    if vuln is None:
        abort(404)

    # Lo que dijo cada fuente (sin raw_json, que pesa mucho)
    sources = {}
    for row in conn.execute(
        """
        SELECT source, source_id, title, description, vendor, product, published,
               cvss_score, cvss_version, cwes, exploited, extra_json, fetched_at
        FROM source_records WHERE cve_id = ?
        """,
        (cve_id,),
    ):
        data = row_to_dict(row)
        data["extra"] = json.loads(data.pop("extra_json") or "{}")
        sources[data.pop("source")] = data

    conflicts = [
        dict(r) for r in conn.execute(
            "SELECT field, source_a, value_a, source_b, value_b FROM conflicts WHERE cve_id = ?",
            (cve_id,),
        )
    ]
    return jsonify(vulnerability=row_to_dict(vuln), sources=sources, conflicts=conflicts)


@app.get("/api/sync")
def sync_status():
    rows = get_db().execute(
        """
        SELECT s.source,
               s.last_success,
               s.cursor,
               (SELECT status      FROM sync_log l WHERE l.source = s.source ORDER BY id DESC LIMIT 1) AS last_status,
               (SELECT finished_at FROM sync_log l WHERE l.source = s.source ORDER BY id DESC LIMIT 1) AS last_run,
               (SELECT error       FROM sync_log l WHERE l.source = s.source ORDER BY id DESC LIMIT 1) AS last_error,
               (SELECT COUNT(*)    FROM source_records r WHERE r.source = s.source)                    AS records
        FROM sync_state s
        ORDER BY s.source
        """
    )
    return jsonify([dict(r) for r in rows])
