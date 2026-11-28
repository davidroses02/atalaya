"""
Exporta la base de datos a ficheros JSON estáticos que lee el panel web.

El panel no habla con la base de datos ni con un servidor: solo lee ficheros.
Así funciona igual en tu PC (con Live Server) que publicado en GitHub Pages.

Uso:
    python -m backend.export               # solo los datos, en frontend/data/ (para Live Server)
    python -m backend.export --site site   # la web COMPLETA en site/: panel + datos (GitHub Pages)
"""
import argparse
import json
import shutil
from pathlib import Path

from backend import config, db

FRONTEND_DIR = config.BASE_DIR / "frontend"
DEFAULT_OUT = FRONTEND_DIR / "data"

# Columnas que van al listado. La ficha completa de cada CVE va en su propio fichero.
LIST_COLUMNS = [
    "cve_id", "title", "vendor", "product", "published", "cvss_score", "cvss_version",
    "epss", "exploited", "in_kev", "in_euvd_exploited", "sources",
]

# En SQLite son 0/1; en JSON queremos true/false
BOOL_COLUMNS = {"exploited", "in_kev", "in_euvd_exploited", "rejected"}


# ---------------------------------------------------------------------------
# Utilidades
# ---------------------------------------------------------------------------

def _to_dict(row) -> dict:
    """Fila de SQLite a diccionario, con los 0/1 convertidos a true/false."""
    data = dict(row)
    for column in BOOL_COLUMNS & data.keys():
        if data[column] is not None:
            data[column] = bool(data[column])
    return data


def _rows(conn, sql: str, params=()) -> list[dict]:
    return [_to_dict(r) for r in conn.execute(sql, params)]


def _write(path: Path, data) -> int:
    """Escribe JSON compacto (sin espacios) y devuelve el tamaño en bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
    path.write_text(text, encoding="utf-8")
    return len(text.encode("utf-8"))


# ---------------------------------------------------------------------------
# Cada fichero que necesita el panel
# ---------------------------------------------------------------------------

def summary(conn) -> dict:
    """Los indicadores de la cabecera del panel."""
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
    return {**dict(row), "rejected_hidden": rejected, "generated_at": db.now_iso()}


def sources(conn) -> list[dict]:
    """Cuántos CVE hay en cada combinación de fuentes."""
    return _rows(
        conn,
        """
        SELECT sources, COUNT(*) AS count
        FROM vulnerabilities
        WHERE rejected = 0
        GROUP BY sources
        ORDER BY count DESC
        """,
    )


def vendors(conn, top: int = 12) -> list[dict]:
    """Los fabricantes con más vulnerabilidades explotadas."""
    return _rows(
        conn,
        """
        SELECT vendor, COUNT(*) AS count
        FROM vulnerabilities
        WHERE rejected = 0 AND exploited = 1 AND vendor IS NOT NULL
        GROUP BY vendor
        ORDER BY count DESC
        LIMIT ?
        """,
        (top,),
    )


def kev_by_month(conn, months: int = 24) -> list[dict]:
    """Entradas al KEV por mes en los últimos N meses."""
    return _rows(
        conn,
        """
        SELECT strftime('%Y-%m', json_extract(extra_json, '$.date_added')) AS month,
               COUNT(*) AS count
        FROM source_records
        WHERE source = 'kev'
          AND json_extract(extra_json, '$.date_added') >= date('now', ?)
        GROUP BY month
        ORDER BY month
        """,
        (f"-{months} months",),
    )


def sync(conn) -> list[dict]:
    """Estado de cada fuente: última ejecución correcta y resultado de la última."""
    return _rows(
        conn,
        """
        SELECT s.source,
               s.last_success,
               (SELECT status FROM sync_log l WHERE l.source = s.source ORDER BY id DESC LIMIT 1) AS last_status,
               (SELECT COUNT(*) FROM source_records r WHERE r.source = s.source)                  AS records
        FROM sync_state s
        ORDER BY s.source
        """,
    )


def vulns(conn) -> list[dict]:
    """El listado completo para el buscador (sin rechazados)."""
    return _rows(
        conn,
        f"""
        SELECT {", ".join(LIST_COLUMNS)}
        FROM vulnerabilities
        WHERE rejected = 0
        ORDER BY published DESC, cve_id DESC
        """,
    )


def details(conn, out_dir: Path) -> int:
    """Un fichero por CVE con la ficha completa: lo que dijo cada fuente y sus conflictos."""
    cve_dir = out_dir / "cve"
    count = 0
    for vuln in conn.execute("SELECT * FROM vulnerabilities WHERE rejected = 0"):
        cve_id = vuln["cve_id"]

        per_source = {}
        for row in conn.execute(
            """
            SELECT source, source_id, title, description, vendor, product, published,
                   cvss_score, cvss_version, cwes, exploited, extra_json, fetched_at
            FROM source_records WHERE cve_id = ?
            """,
            (cve_id,),
        ):
            data = _to_dict(row)
            data["extra"] = json.loads(data.pop("extra_json") or "{}")
            per_source[data.pop("source")] = data

        conflicts = _rows(
            conn,
            "SELECT field, source_a, value_a, source_b, value_b FROM conflicts WHERE cve_id = ?",
            (cve_id,),
        )

        _write(cve_dir / f"{cve_id}.json", {
            "vulnerability": _to_dict(vuln),
            "sources": per_source,
            "conflicts": conflicts,
        })
        count += 1
    return count


# ---------------------------------------------------------------------------
# Todo junto
# ---------------------------------------------------------------------------

def export_all(conn, out_dir: Path) -> dict:
    """Genera todos los ficheros en out_dir. Devuelve un resumen de lo escrito."""
    # Empezamos de cero: si un CVE se rechazó desde la última vez, su ficha antigua desaparece
    if out_dir.exists():
        shutil.rmtree(out_dir)

    sizes = {
        "summary.json": _write(out_dir / "summary.json", summary(conn)),
        "sources.json": _write(out_dir / "sources.json", sources(conn)),
        "vendors.json": _write(out_dir / "vendors.json", vendors(conn)),
        "kev_by_month.json": _write(out_dir / "kev_by_month.json", kev_by_month(conn)),
        "sync.json": _write(out_dir / "sync.json", sync(conn)),
        "vulns.json": _write(out_dir / "vulns.json", vulns(conn)),
    }
    detail_count = details(conn, out_dir)
    return {"files": sizes, "details": detail_count}


def build_site(conn, site_dir: Path) -> dict:
    """Construye la web completa para publicar: el panel (frontend/) más los datos.

    Es exactamente lo que se sube a GitHub Pages.
    """
    # Salvaguarda: si la pipeline no ha traído nada, NO publicamos una web vacía
    # encima de la que ya funciona. SystemExit hace que el workflow falle y avise.
    total = conn.execute("SELECT COUNT(*) FROM vulnerabilities WHERE rejected = 0").fetchone()[0]
    if total == 0:
        raise SystemExit("[export] La base de datos está vacía: no se construye la web")

    if site_dir.exists():
        shutil.rmtree(site_dir)
    # Copiamos el panel sin la carpeta data/ local ni los .gitkeep
    shutil.copytree(FRONTEND_DIR, site_dir, ignore=shutil.ignore_patterns("data", ".gitkeep"))
    return export_all(conn, site_dir / "data")


def main() -> None:
    parser = argparse.ArgumentParser(description="Exporta Atalaya a JSON estático")
    # Las dos opciones son excluyentes: o solo datos (--out) o la web completa (--site)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--out", type=Path, default=DEFAULT_OUT, help="carpeta de salida de los datos")
    group.add_argument("--site", type=Path, help="construir la web completa en esta carpeta")
    args = parser.parse_args()

    conn = db.get_connection()
    try:
        if args.site:
            result = build_site(conn, args.site)
            data_dir = args.site / "data"
        else:
            result = export_all(conn, args.out)
            data_dir = args.out
    finally:
        conn.close()

    for name, size in result["files"].items():
        print(f"[export] {name:<20} {size / 1024:8.1f} KB")
    print(f"[export] {result['details']} fichas en {data_dir / 'cve'}")
    if args.site:
        print(f"[export] Web lista en {args.site}: ábrela con un servidor, no con doble clic")


if __name__ == "__main__":
    main()
