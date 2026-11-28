"""Tests de la homogeneización. merge_one es pura: se prueba con diccionarios."""
import json

from backend import db, merge
from backend.merge import merge_one


def _row(source, extra=None, **fields):
    """Una fila de source_records como diccionario, con solo lo que el test necesita."""
    base = {
        "title": None, "description": None, "vendor": None, "product": None,
        "published": None, "cvss_score": None, "cvss_version": None,
        "cwes": None, "exploited": None,
    }
    base.update(fields)
    base["source"] = source
    base["extra_json"] = json.dumps(extra or {})
    return base


CVE = "CVE-2024-0001"


def test_solo_kev():
    vuln, conflicts = merge_one(CVE, {"kev": _row("kev", vendor="Microsoft", exploited=1)})
    assert vuln["in_kev"] == 1 and vuln["exploited"] == 1
    assert vuln["sources"] == "kev"
    assert vuln["cvss_score"] is None
    assert conflicts == []


def test_tres_fuentes_aplica_las_prioridades():
    by_source = {
        "kev": _row("kev", vendor="Microsoft", description="Desc KEV", cwes="CWE-79", exploited=1),
        "cveorg": _row("cveorg", vendor="Microsoft Corporation", description="Desc oficial",
                       cvss_score=9.8, cvss_version="3.1", cwes="CWE-79,CWE-20",
                       extra={"cvss_source": "cna", "state": "PUBLISHED"}),
        "euvd": _row("euvd", vendor="Microsoft", cvss_score=9.5, cvss_version="3.1",
                     exploited=1, extra={"epss": 12.5}),
    }
    vuln, conflicts = merge_one(CVE, by_source)
    assert vuln["description"] == "Desc oficial"      # manda CVE.org
    assert vuln["vendor"] == "Microsoft"              # manda el KEV
    assert vuln["cvss_score"] == 9.8 and vuln["cvss_source"] == "cveorg:cna"
    assert vuln["cwes"] == "CWE-79,CWE-20"            # unión sin repetir
    assert vuln["epss"] == 12.5
    assert vuln["in_euvd_exploited"] == 1
    assert vuln["sources"] == "kev,cveorg,euvd"
    assert conflicts == []                            # 9.8 frente a 9.5: menos de 1 punto


def test_conflicto_de_cvss_misma_version():
    by_source = {
        "cveorg": _row("cveorg", cvss_score=9.8, cvss_version="3.1"),
        "euvd": _row("euvd", cvss_score=6.5, cvss_version="3.1"),
    }
    _, conflicts = merge_one(CVE, by_source)
    assert [c["field"] for c in conflicts] == ["cvss"]


def test_sin_conflicto_si_las_versiones_son_distintas():
    by_source = {
        "cveorg": _row("cveorg", cvss_score=9.8, cvss_version="3.1"),
        "euvd": _row("euvd", cvss_score=6.5, cvss_version="4.0"),
    }
    _, conflicts = merge_one(CVE, by_source)
    assert conflicts == []


def test_conflicto_de_fabricante():
    by_source = {
        "kev": _row("kev", vendor="Apache"),
        "euvd": _row("euvd", vendor="Oracle"),
    }
    _, conflicts = merge_one(CVE, by_source)
    assert conflicts[0]["field"] == "vendor"
    assert {conflicts[0]["value_a"], conflicts[0]["value_b"]} == {"Apache", "Oracle"}


def test_rechazado_se_marca():
    vuln, _ = merge_one(CVE, {"cveorg": _row("cveorg", extra={"state": "REJECTED"})})
    assert vuln["rejected"] == 1
    assert vuln["exploited"] == 0


def test_explotada_solo_segun_la_ue():
    vuln, _ = merge_one(CVE, {"euvd": _row("euvd", exploited=1, cvss_score=7.0, cvss_version="3.1")})
    assert vuln["exploited"] == 1 and vuln["in_kev"] == 0
    assert vuln["cvss_source"] == "euvd"


def test_migracion_idempotente(tmp_path):
    conn = db.get_connection(tmp_path / "t.db")
    db.init_db(conn)
    db.init_db(conn)                                  # la segunda vez no debe fallar
    assert conn.execute("PRAGMA user_version").fetchone()[0] == max(db.MIGRATIONS)
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(vulnerabilities)")}
    assert {"epss", "cvss_source", "rejected", "in_euvd_exploited"} <= columns
    conn.close()


def test_rebuild_de_principio_a_fin(tmp_path):
    from backend.sources.base import Record
    conn = db.get_connection(tmp_path / "t.db")
    db.init_db(conn)
    with conn:
        db.upsert_records(conn, [Record(cve_id=CVE, source="kev", source_id=CVE, vendor="Apache", exploited=True)])
        db.upsert_records(conn, [Record(cve_id=CVE, source="euvd", source_id="EUVD-2024-1", vendor="Oracle",
                                        exploited=True, extra={"epss": 3.2})])
    total, n_conflicts = merge.rebuild(conn)
    row = conn.execute("SELECT * FROM vulnerabilities").fetchone()
    assert total == 1 and n_conflicts == 1
    assert row["vendor"] == "Apache" and row["epss"] == 3.2 and row["sources"] == "kev,euvd"
    conn.close()