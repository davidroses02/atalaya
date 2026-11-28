"""Tests del adaptador KEV. Se ejecutan con: pytest -v"""
from datetime import date

import pytest

from backend.sources.base import validate
from backend.sources.kev import KevSource


def _entrada(cve, **cambios):
    """Una entrada del KEV con valores normales; permite cambiar alguno."""
    base = {
        "cveID": cve,
        "vendorProject": "Microsoft",
        "product": "Windows",
        "vulnerabilityName": "Windows Example Vulnerability",
        "dateAdded": "2024-01-10",
        "shortDescription": "Descripción de ejemplo.",
        "requiredAction": "Apply updates per vendor instructions.",
        "dueDate": "2024-01-31",
        "knownRansomwareCampaignUse": "Unknown",
        "notes": "https://example.com",
        "cwes": ["CWE-79"],
        "forensicTriage": "No",
    }
    base.update(cambios)
    return base


@pytest.fixture
def records():
    raw = [
        _entrada("CVE-2024-0001", knownRansomwareCampaignUse="Known", forensicTriage="Yes"),
        _entrada("CVE-2024-0002", vendorProject="  Cisco  ", notes=""),
        _entrada("CVE-2024-0003", cwes=[]),
    ]
    return KevSource().normalize(raw)


def test_un_record_por_entrada(records):
    assert len(records) == 3


def test_quita_espacios(records):
    assert records[1].vendor == "Cisco"


def test_convierte_fechas(records):
    assert records[0].extra["date_added"] == date(2024, 1, 10)


def test_booleanos(records):
    assert records[0].extra["ransomware"] is True
    assert records[1].extra["ransomware"] is False
    assert records[0].extra["forensic_triage"] is True


def test_texto_vacio_es_none(records):
    assert records[1].extra["notes"] is None


def test_lo_que_el_kev_no_sabe(records):
    assert all(r.exploited is True for r in records)
    assert all(r.cvss_score is None and r.published is None for r in records)


def test_forensic_triage_ausente():
    entrada = _entrada("CVE-2024-0004")
    del entrada["forensicTriage"]
    [record] = KevSource().normalize([entrada])
    assert record.extra["forensic_triage"] is None


def test_validate_detecta_duplicados(records):
    with pytest.raises(ValueError):
        validate(records + [records[0]])


def test_validate_detecta_formato_malo(records):
    records[0].cve_id = "CVE-24-1"
    with pytest.raises(ValueError):
        validate(records)