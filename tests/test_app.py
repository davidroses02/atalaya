"""Tests de la API con el cliente de pruebas de Flask y una base de datos temporal."""
from datetime import date

import pytest

from backend import db, merge
from backend.app import app
from backend.sources.base import Record


@pytest.fixture
def client(tmp_path):
    """Prepara una base de datos pequeña con casos conocidos y un cliente de pruebas."""
    path = tmp_path / "api.db"
    conn = db.get_connection(path)
    db.init_db(conn)
    with conn:
        # CVE-2024-0001: en las tres fuentes, con CVSS distinto (conflicto)
        db.upsert_records(conn, [
            Record(cve_id="CVE-2024-0001", source="kev", source_id="CVE-2024-0001",
                   vendor="Microsoft", exploited=True, extra={"date_added": date(2024, 1, 10)}),
        ])
        db.upsert_records(conn, [
            Record(cve_id="CVE-2024-0001", source="cveorg", source_id="CVE-2024-0001",
                   description="Remote code execution", published=date(2024, 1, 5),
                   cvss_score=9.8, cvss_version="3.1", extra={"state": "PUBLISHED", "cvss_source": "cna"}),
            # CVE-2024-0003: solo en CVE.org, sin explotar
            Record(cve_id="CVE-2024-0003", source="cveorg", source_id="CVE-2024-0003",
                   vendor="Apache", published=date(2024, 2, 1), cvss_score=5.0, cvss_version="3.1",
                   extra={"state": "PUBLISHED"}),
            # CVE-2024-0004: rechazado
            Record(cve_id="CVE-2024-0004", source="cveorg", source_id="CVE-2024-0004",
                   extra={"state": "REJECTED"}),
        ])
        db.upsert_records(conn, [
            Record(cve_id="CVE-2024-0001", source="euvd", source_id="EUVD-2024-1",
                   cvss_score=6.0, cvss_version="3.1", exploited=True, extra={"epss": 50.0}),
            # CVE-2024-0002: explotada solo según la UE
            Record(cve_id="CVE-2024-0002", source="euvd", source_id="EUVD-2024-2", vendor="Oracle",
                   cvss_score=7.5, cvss_version="3.1", exploited=True, extra={"epss": 10.0}),
        ])
        db.mark_success(conn, "kev")
    merge.rebuild(conn)
    conn.close()

    app.config.update(TESTING=True, DB_PATH=path)
    with app.test_client() as test_client:
        yield test_client


def test_health(client):
    assert client.get("/api/health").get_json() == {"status": "ok"}


def test_sirve_el_panel(client):
    response = client.get("/")
    assert response.status_code == 200
    assert b"Atalaya" in response.data


def test_summary(client):
    data = client.get("/api/stats/summary").get_json()
    assert data["total"] == 3                 # el rechazado no cuenta
    assert data["exploited"] == 2
    assert data["in_both"] == 1
    assert data["only_euvd"] == 1
    assert data["rejected_hidden"] == 1
    assert data["generated_at"] is not None   # sale de la última sincronización


def test_listado_y_paginacion(client):
    data = client.get("/api/vulns?limit=1&sort=cvss").get_json()
    assert data["total"] == 3
    assert len(data["items"]) == 1
    assert data["items"][0]["cve_id"] == "CVE-2024-0001"   # el de mayor CVSS
    assert data["items"][0]["exploited"] is True           # booleano, no 1


def test_filtro_solo_ue(client):
    data = client.get("/api/vulns?in_kev=0&in_euvd=1").get_json()
    assert [i["cve_id"] for i in data["items"]] == ["CVE-2024-0002"]


def test_busqueda_por_fabricante(client):
    data = client.get("/api/vulns?q=oracle").get_json()
    assert [i["cve_id"] for i in data["items"]] == ["CVE-2024-0002"]


def test_rechazados_se_pueden_pedir(client):
    assert client.get("/api/vulns?include_rejected=1").get_json()["total"] == 4


def test_limit_invalido_da_400(client):
    response = client.get("/api/vulns?limit=abc")
    assert response.status_code == 400
    assert "error" in response.get_json()


def test_limit_enorme_se_ajusta(client):
    assert client.get("/api/vulns?limit=9999").get_json()["limit"] == 200


def test_sort_fuera_de_lista_da_400(client):
    assert client.get("/api/vulns?sort=cvss_score;DROP TABLE x").status_code == 400


def test_inyeccion_por_vendor_no_funciona(client):
    data = client.get("/api/vulns", query_string={"vendor": "x' OR '1'='1"}).get_json()
    assert data["total"] == 0


def test_porcentaje_no_es_comodin(client):
    assert client.get("/api/vulns", query_string={"q": "%"}).get_json()["total"] == 0


def test_ficha_con_fuentes_y_conflictos(client):
    data = client.get("/api/vulns/cve-2024-0001").get_json()     # en minúsculas también vale
    assert set(data["sources"]) == {"kev", "cveorg", "euvd"}
    assert data["sources"]["euvd"]["extra"]["epss"] == 50.0
    assert [c["field"] for c in data["conflicts"]] == ["cvss"]  # 9.8 frente a 6.0


def test_ficha_errores(client):
    assert client.get("/api/vulns/no-es-un-cve").status_code == 400
    assert client.get("/api/vulns/CVE-2099-9999").status_code == 404


def test_ruta_inexistente_da_json(client):
    response = client.get("/api/no-existe")
    assert response.status_code == 404
    assert response.get_json() == {"error": "no encontrado"}
