"""
Pipeline de Atalaya: ejecuta las fuentes, valida, guarda y reconstruye.

Uso:
    python -m backend.pipeline                          # todas las fuentes
    python -m backend.pipeline --source kev             # solo una
    python -m backend.pipeline --source cveorg --limit 20
"""
import argparse
import time

from backend import db
from backend.sources.base import Source, validate
from backend.sources.cveorg import CveOrgSource
from backend.sources.kev import KevSource

SOURCE_NAMES = ["kev", "cveorg"]      # en la Fase 5 añadirás "euvd"


def build_source(name: str, conn, limit: int | None) -> Source:
    """Crea una fuente. Va después de la anterior porque CVE.org depende del KEV."""
    if name == "kev":
        return KevSource()
    if name == "cveorg":
        return CveOrgSource(
            cve_ids=db.kev_ids(conn),               # los IDs que el KEV acaba de guardar
            since=db.get_cursor(conn, "cveorg"),    # dónde se quedó la última vez
            limit=limit,
        )
    raise ValueError(f"fuente desconocida: {name}")


def run_source(conn, source: Source) -> bool:
    """Ejecuta UNA fuente de principio a fin. Devuelve True si fue bien."""
    log_id = db.log_start(conn, source.name)
    try:
        raw = source.fetch()
        records = source.normalize(raw)
        validate(records)

        with conn:
            new = db.upsert_records(conn, records)
            # getattr(objeto, "atributo", None): lee el atributo si existe, o None.
            # El KEV no tiene cursor; CVE.org sí.
            db.mark_success(conn, source.name, getattr(source, "new_cursor", None))

        db.log_finish(conn, log_id, fetched=len(records), new_records=new)
        print(f"[{source.name}] {len(records)} registros, {new} nuevos")
        return True

    except Exception as error:
        db.log_finish(conn, log_id, status="error", error=repr(error))
        print(f"[{source.name}] ERROR: {error}")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Pipeline de Atalaya")
    parser.add_argument("--source", choices=SOURCE_NAMES, help="ejecutar solo una fuente")
    parser.add_argument("--limit", type=int, help="procesar como máximo N elementos (para pruebas)")
    args = parser.parse_args()

    start = time.perf_counter()
    conn = db.get_connection()
    results = {}
    try:
        db.init_db(conn)

        names = [args.source] if args.source else SOURCE_NAMES
        for name in names:
            # Cada fuente se crea justo antes de ejecutarse, con la base de datos ya al día
            source = build_source(name, conn, args.limit)
            results[name] = run_source(conn, source)

        with conn:
            db.rebuild_vulnerabilities(conn)

        total = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        elapsed = time.perf_counter() - start
        print(f"[pipeline] {total} vulnerabilidades en la vista unificada ({elapsed:.1f} s)")
    finally:
        conn.close()

    if not all(results.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()