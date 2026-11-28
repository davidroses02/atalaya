"""Fase 3: ejecuta las fuentes, valida, guarda y combina."""
"""
Pipeline de Atalaya: ejecuta las fuentes, valida, guarda y reconstruye.

Uso:
    python -m backend.pipeline               # todas las fuentes
    python -m backend.pipeline --source kev  # solo una
"""
import argparse
import time

from backend import db
from backend.sources.base import Source, validate
from backend.sources.kev import KevSource


def build_sources() -> list[Source]:
    """Las fuentes activas. En las fases 4 y 5 añadirás CVE.org y EUVD aquí."""
    return [KevSource()]


def run_source(conn, source: Source) -> bool:
    """Ejecuta UNA fuente de principio a fin. Devuelve True si fue bien."""
    log_id = db.log_start(conn, source.name)
    try:
        raw = source.fetch()
        records = source.normalize(raw)
        validate(records)                       # si falla, no se escribe nada

        # Transacción: o se guarda todo, o nada. Si algo falla dentro del
        # "with", SQLite deshace los cambios (rollback) automáticamente.
        with conn:
            new = db.upsert_records(conn, records)
            db.mark_success(conn, source.name)

        db.log_finish(conn, log_id, fetched=len(records), new_records=new)
        print(f"[{source.name}] {len(records)} registros, {new} nuevos")
        return True

    except Exception as error:
        # Capturamos cualquier error A PROPÓSITO: que falle una fuente no debe
        # impedir que se ejecuten las demás. Queda apuntado en sync_log.
        db.log_finish(conn, log_id, status="error", error=repr(error))
        print(f"[{source.name}] ERROR: {error}")
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Pipeline de Atalaya")
    parser.add_argument("--source", help="ejecutar solo una fuente: kev, cveorg o euvd")
    args = parser.parse_args()

    start = time.perf_counter()          # para medir cuánto tarda
    conn = db.get_connection()
    try:
        db.init_db(conn)

        sources = build_sources()
        if args.source:
            sources = [s for s in sources if s.name == args.source]
            if not sources:
                parser.error(f"fuente desconocida: {args.source}")

        results = {s.name: run_source(conn, s) for s in sources}

        with conn:
            db.rebuild_vulnerabilities(conn)

        total = conn.execute("SELECT COUNT(*) FROM vulnerabilities").fetchone()[0]
        elapsed = time.perf_counter() - start
        print(f"[pipeline] {total} vulnerabilidades en la vista unificada ({elapsed:.1f} s)")
    finally:
        conn.close()                     # se cierra pase lo que pase

    # Código de salida distinto de 0 si alguna fuente falló.
    # GitHub Actions (Fase 10) lo usará para marcar la ejecución en rojo.
    if not all(results.values()):
        raise SystemExit(1)


if __name__ == "__main__":
    main()