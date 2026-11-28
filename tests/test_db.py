"""Tests de db.py con una base de datos temporal (no toca data/atalaya.db)."""
import json
from datetime import date

import pytest

from backend import db
from backend.sources.base import Record


@pytest.fixture
def conn(tmp_path):
    """tmp_path es una carpeta temporal que pytest crea y borra para cada test."""
    connection = db.get_connection(tmp_path / "test.db")
    db.init_db(connection)
    yield connection          # el test se ejecuta aquí
    connection.close()        # y esto se ejecuta al terminar, falle o no


def _rec(cve, title="Título"):
    return Record(
        cve_id=cve, source="kev", source_id=cve, title=title,
        exploited=True, cwes=["CWE-79"], extra={"date_added": date(2024, 1, 10)},
    )


def _count(conn, table):
    return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_upsert_cuenta_solo_los_nuevos(conn):
    with conn:
        assert db.upsert_records(conn, [_rec("CVE-2024-0001"), _rec("CVE-2024-0002")]) == 2
    with conn:
        assert db.upsert_records(conn, [_rec("CVE-2024-0001"), _rec("CVE-2024-0003")]) == 1
    assert _count(conn, "source_records") == 3


def test_upsert_actualiza_en_vez_de_duplicar(conn):
    with conn:
        db.upsert_records(conn, [_rec("CVE-2024-0001", title="Viejo")])
        db.upsert_records(conn, [_rec("CVE-2024-0001", title="Nuevo")])
    row = conn.execute("SELECT title FROM source_records").fetchone()
    assert _count(conn, "source_records") == 1
    assert row["title"] == "Nuevo"


def test_extra_se_guarda_como_json(conn):
    with conn:
        db.upsert_records(conn, [_rec("CVE-2024-0001")])
    row = conn.execute(
        "SELECT json_extract(extra_json, '$.date_added') AS d, cwes, exploited FROM source_records"
    ).fetchone()
    assert row["d"] == "2024-01-10"
    assert row["cwes"] == "CWE-79"
    assert row["exploited"] == 1


def test_rebuild_crea_la_vista_unificada(conn):
    with conn:
        db.upsert_records(conn, [_rec("CVE-2024-0001"), _rec("CVE-2024-0002")])
        db.rebuild_vulnerabilities(conn)
    assert _count(conn, "vulnerabilities") == 2
    assert conn.execute("SELECT MIN(in_kev) FROM vulnerabilities").fetchone()[0] == 1