"""Tests del adaptador EUVD. Sin internet: usan una sesión HTTP falsa."""
import json
from datetime import date, datetime

import pytest

from backend.sources.euvd import EuvdSource, parse_euvd_date, split_aliases, vendor_product


# --- Fechas ----------------------------------------------------------------

def test_fecha_pm():
    assert parse_euvd_date("Oct 13, 2026, 7:01:26 PM") == datetime(2026, 10, 13, 19, 1, 26)


def test_fecha_medianoche():
    assert parse_euvd_date("Oct 13, 2026, 12:00:00 AM") == datetime(2026, 10, 13, 0, 0, 0)


def test_fecha_mediodia():
    assert parse_euvd_date("Jan 5, 2025, 12:30:00 PM") == datetime(2025, 1, 5, 12, 30, 0)


def test_fecha_invalida():
    assert parse_euvd_date(None) is None
    assert parse_euvd_date("2026-10-13") is None


# --- Alias y fabricante -----------------------------------------------------

def test_split_aliases():
    cves, otros = split_aliases("CVE-2026-96951\nGHSA-hjr5-mppg-mjq7\n")
    assert cves == ["CVE-2026-96951"]
    assert otros == ["GHSA-hjr5-mppg-mjq7"]


def test_split_aliases_vacio():
    assert split_aliases(None) == ([], [])
    assert split_aliases("") == ([], [])


def test_vendor_product():
    item = {
        "enisaIdVendor": [{"vendor": {"name": "Microsoft"}}],
        "enisaIdProduct": [{"product": {"name": "Windows 11"}}],
    }
    assert vendor_product(item) == ("Microsoft", "Windows 11")
    assert vendor_product({}) == (None, None)


# --- Normalización ----------------------------------------------------------

def _item(euvd_id, aliases, updated="Oct 21, 2026, 9:02:34 PM"):
    return {
        "id": euvd_id,
        "description": "Descripción de ejemplo.",
        "datePublished": "Oct 13, 2026, 7:01:26 PM",
        "dateUpdated": updated,
        "baseScore": 8.8,
        "baseScoreVersion": "3.1",
        "aliases": aliases,
        "epss": 1.51,
        "exploitedSince": "Oct 13, 2026, 12:00:00 AM",
        "enisaIdVendor": [{"vendor": {"name": "Microsoft"}}],
        "enisaIdProduct": [],
    }


def test_normalize_campos():
    [r] = EuvdSource(session=object()).normalize([_item("EUVD-2026-1", "CVE-2026-0001\n")])
    assert r.cve_id == "CVE-2026-0001" and r.source_id == "EUVD-2026-1"
    assert r.published == date(2026, 10, 13)
    assert r.cvss_score == 8.8 and r.exploited is True
    assert r.extra["epss"] == 1.51


def test_normalize_un_record_por_cve():
    records = EuvdSource(session=object()).normalize([_item("EUVD-2026-1", "CVE-2026-0001\nCVE-2026-0002\n")])
    assert sorted(r.cve_id for r in records) == ["CVE-2026-0001", "CVE-2026-0002"]
    assert {r.source_id for r in records} == {"EUVD-2026-1"}


def test_normalize_sin_cve_se_salta():
    source = EuvdSource(session=object())
    assert source.normalize([_item("EUVD-2026-1", "GHSA-aaaa-bbbb-cccc\n")]) == []
    assert source.skipped_no_cve == 1


def test_normalize_duplicado_gana_el_mas_reciente():
    viejo = _item("EUVD-2026-1", "CVE-2026-0001\n", updated="Jan 1, 2026, 10:00:00 AM")
    nuevo = _item("EUVD-2026-2", "CVE-2026-0001\n", updated="Feb 1, 2026, 10:00:00 AM")
    [r] = EuvdSource(session=object()).normalize([viejo, nuevo])
    assert r.source_id == "EUVD-2026-2"


# --- Paginador con una sesión falsa ------------------------------------------

class FakeResponse:
    """Imita lo mínimo de requests.Response que usa el paginador."""
    def __init__(self, data):
        self._data = data
        self.content = json.dumps(data).encode()

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


class FakeSession:
    """Devuelve páginas preparadas. Con ignore_page imita una API que ignora "page"."""
    def __init__(self, pages, ignore_page=False):
        self.pages = pages
        self.ignore_page = ignore_page
        self.calls = 0

    def get(self, url, params=None, timeout=None):
        self.calls += 1
        page = 0 if self.ignore_page else params["page"]
        if page < len(self.pages):
            return FakeResponse(self.pages[page])
        return FakeResponse({"items": [], "total": 0})


@pytest.fixture
def no_sleep(monkeypatch):
    """Sustituye time.sleep por una función que no hace nada, solo durante el test."""
    monkeypatch.setattr("backend.sources.euvd.time.sleep", lambda seconds: None)


def test_paginador_recorre_todas_las_paginas(tmp_path, no_sleep):
    pages = [
        {"items": [{"id": "A"}, {"id": "B"}], "total": 3},
        {"items": [{"id": "C"}], "total": 3},
    ]
    source = EuvdSource(session=FakeSession(pages))
    source.raw_dir = tmp_path                       # que no escriba en data/raw de verdad
    assert [it["id"] for it in source.paginate({})] == ["A", "B", "C"]
    assert source.session.calls == 2                # paró al llegar a total


def test_paginador_no_se_atasca_si_la_api_repite_pagina(tmp_path, no_sleep):
    pages = [{"items": [{"id": "A"}, {"id": "B"}], "total": 100}]
    source = EuvdSource(session=FakeSession(pages, ignore_page=True))
    source.raw_dir = tmp_path
    assert [it["id"] for it in source.paginate({})] == ["A", "B"]
    assert source.session.calls == 2                # la 2.ª página no traía nada nuevo: fin