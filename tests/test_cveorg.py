"""Tests del adaptador de CVE.org. Sin internet: datos inventados y una ficha real guardada."""
import json
from datetime import date
from pathlib import Path

import pytest

from backend.sources.cveorg import (
    CveOrgSource, best_cvss, cwes, dig, english_description, parse_date, vendor_product,
)

FIXTURE = Path(__file__).parent / "fixtures" / "CVE-2021-44228.json"


def _registro(cna=None, adp=None, state="PUBLISHED"):
    """Un registro CVE mínimo, con solo lo que cada test necesita."""
    return {
        "cveMetadata": {
            "cveId": "CVE-2024-1234",
            "state": state,
            "datePublished": "2024-03-01T10:00:00.000Z",
            "assignerShortName": "ejemplo",
        },
        "containers": {"cna": cna or {}, "adp": adp or []},
    }


def test_dig_no_se_rompe():
    data = {"a": {"b": [{"c": 1}]}}
    assert dig(data, "a", "b", 0, "c") == 1
    assert dig(data, "a", "x", "c") is None            # falta un nivel
    assert dig(data, "a", "b", 5, default="no") == "no"  # índice fuera de rango


def test_parse_date():
    assert parse_date("2021-12-10T00:00:00.000Z") == date(2021, 12, 10)
    assert parse_date(None) is None
    assert parse_date("basura") is None


def test_descripcion_en_ingles():
    cna = {"descriptions": [{"lang": "es", "value": "Hola"}, {"lang": "en-US", "value": "Hello"}]}
    assert english_description(cna) == "Hello"


def test_descripcion_de_rechazado():
    cna = {"rejectedReasons": [{"lang": "en", "value": "Duplicate of CVE-2024-0001"}]}
    assert english_description(cna) == "Duplicate of CVE-2024-0001"


def test_vendor_na_es_none():
    assert vendor_product({"affected": [{"vendor": "n/a", "product": "n/a"}]}) == (None, None)
    assert vendor_product({}) == (None, None)


def test_cvss_prefiere_el_cna_y_la_version_mas_moderna():
    cna = {"metrics": [{"cvssV3_1": {"baseScore": 7.5}}, {"cvssV4_0": {"baseScore": 8.7}}]}
    assert best_cvss(_registro(cna=cna)) == (8.7, "4.0", "cna")


def test_cvss_cae_al_adp_si_el_cna_no_tiene():
    adp = [{"providerMetadata": {"shortName": "CISA-ADP"}, "metrics": [{"cvssV3_1": {"baseScore": 9.8}}]}]
    assert best_cvss(_registro(cna={"metrics": []}, adp=adp)) == (9.8, "3.1", "CISA-ADP")


def test_sin_cvss_en_ninguna_parte():
    assert best_cvss(_registro()) == (None, None, None)


def test_cwes_une_cna_y_adp_sin_repetir():
    cna = {"problemTypes": [{"descriptions": [{"cweId": "CWE-79"}, {"description": "texto sin cweId"}]}]}
    adp = [{"problemTypes": [{"descriptions": [{"cweId": "CWE-79"}, {"cweId": "CWE-20"}]}]}]
    assert cwes(_registro(cna=cna, adp=adp)) == ["CWE-79", "CWE-20"]


def test_normalize_registro_rechazado():
    cna = {"rejectedReasons": [{"lang": "en", "value": "Rejected."}]}
    [record] = CveOrgSource().normalize([_registro(cna=cna, state="REJECTED")])
    assert record.extra["state"] == "REJECTED"
    assert record.exploited is None
    assert record.published == date(2024, 3, 1)


@pytest.mark.skipif(not FIXTURE.exists(), reason="falta la ficha de Log4Shell en tests/fixtures")
def test_log4shell_real():
    item = json.loads(FIXTURE.read_text(encoding="utf-8"))
    [record] = CveOrgSource().normalize([item])
    assert record.cve_id == "CVE-2021-44228"
    assert record.published.year == 2021
    assert "JNDI" in record.description
    assert record.vendor is not None