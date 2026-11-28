"""Tests de la exportación a JSON estático, con una base de datos temporal."""
import json
from datetime import date

import pytest

from backend import db, export, merge
from backend.sources.base import Record


@pytest.fixture
def conn(tmp_path):
    """Una base de datos pequeña con un caso de cada tipo."""
    connection = db.get_connection(tmp_path / "t.db")
    db.init_db(connection)
    with connection:
        db.upsert_records(connection, [
            Record(cve_id="CVE-2024-0001", source="kev", source_id="CVE-2024-0001", vendor="Apache",
                   exploited=True, extra={"date_added": date.today()}),
        ])
        db.upsert_records(connection, [
            Record(cve_id="CVE-2024-0001", source="cveorg", source_id="CVE-2024-0001",
                   published=date(2024, 1, 5), cvss_score=9.8, cvss_version="3.1",
                   extra={"state": "PUBLISHED", "cvss_source": "cna"}),
            Record(cve_id="CVE-2024-0009", source="cveorg", source_id="CVE-2024-0009",
                   extra={"state": "REJECTED"}),
        ])
        db.upsert_records(connection, [
            Record(cve_id="CVE-2024-0002", source="euvd", source_id="EUVD-2024-2", vendor="Oracle",
                   cvss_score=7.5, cvss_version="3.1", exploited=True, extra={"epss": 10.0}),
        ])
        db.mark_success(connection, "kev")
    merge.rebuild(connection)
    yield connection
    connection.close()


def _read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_genera_todos_los_ficheros(conn, tmp_path):
    out = tmp_path / "data"
    export.export_all(conn, out)
    for name in ("summary", "sources", "vendors", "kev_by_month", "sync", "vulns"):
        assert (out / f"{name}.json").exists(), name


def test_resumen(conn, tmp_path):
    out = tmp_path / "data"
    export.export_all(conn, out)
    summary = _read(out / "summary.json")
    assert summary["total"] == 2              # el rechazado no cuenta
    assert summary["only_euvd"] == 1
    assert summary["rejected_hidden"] == 1


def test_listado_con_booleanos_y_sin_rechazados(conn, tmp_path):
    out = tmp_path / "data"
    export.export_all(conn, out)
    vulns = _read(out / "vulns.json")
    assert {v["cve_id"] for v in vulns} == {"CVE-2024-0001", "CVE-2024-0002"}
    assert all(isinstance(v["exploited"], bool) for v in vulns)


def test_una_ficha_por_cve(conn, tmp_path):
    out = tmp_path / "data"
    result = export.export_all(conn, out)
    assert result["details"] == 2
    ficha = _read(out / "cve" / "CVE-2024-0001.json")
    assert set(ficha["sources"]) == {"kev", "cveorg"}
    assert ficha["vulnerability"]["cvss_score"] == 9.8
    assert not (out / "cve" / "CVE-2024-0009.json").exists()   # rechazado: sin ficha


def test_borra_restos_de_la_exportacion_anterior(conn, tmp_path):
    out = tmp_path / "data"
    (out / "cve").mkdir(parents=True)
    (out / "cve" / "CVE-1999-0001.json").write_text("{}")      # una ficha vieja
    export.export_all(conn, out)
    assert not (out / "cve" / "CVE-1999-0001.json").exists()


def test_build_site_incluye_panel_y_datos(conn, tmp_path):
    site = tmp_path / "site"
    export.build_site(conn, site)
    assert (site / "index.html").exists()
    assert (site / "js" / "main.js").exists()
    assert (site / "data" / "summary.json").exists()
    assert not list(site.rglob(".gitkeep"))


def test_build_site_se_niega_si_no_hay_datos(tmp_path):
    vacia = db.get_connection(tmp_path / "vacia.db")
    db.init_db(vacia)
    with pytest.raises(SystemExit):
        export.build_site(vacia, tmp_path / "site")
    vacia.close()
