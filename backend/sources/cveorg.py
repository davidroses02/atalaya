"""Fase 4: adaptador de CVE.org."""
"""
Adaptador de CVE.org (la lista oficial de CVE, mantenida por MITRE).

Dos modos que se pueden combinar:
- kev:   descarga la ficha de cada CVE que ya está en el KEV.
- delta: lee deltaLog.json y descarga los CVE nuevos o modificados
         desde la última ejecución (el "cursor").

Cada ficha se guarda en data/raw/cveorg/<CVE-ID>.json y hace de caché:
si ya existe, no se vuelve a descargar (salvo que el delta diga que cambió).
"""
import json
import re
import time
from datetime import date, datetime, timedelta, timezone

import requests

from backend import config
from backend.http import TIMEOUT, make_session
from backend.sources.base import Record, Source

PAUSE = 0.25                      # segundos entre descargas: cortesía con la API
FIRST_RUN_DAYS = 2                # sin cursor previo, el delta mira solo los últimos 2 días
EMPTY_VALUES = {"", "n/a", "unknown", "-"}
CWE_RE = re.compile(r"^CWE-\d+$")

# Versiones de CVSS de la más moderna a la más antigua: nos quedamos con la primera que exista
CVSS_KEYS = [("cvssV4_0", "4.0"), ("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV2_0", "2.0")]


# ---------------------------------------------------------------------------
# Funciones auxiliares: una por problema, fáciles de probar por separado
# ---------------------------------------------------------------------------

def dig(data, *keys, default=None):
    """Navega por un JSON anidado sin romperse si falta algún nivel.

    dig(item, "containers", "cna", "metrics") equivale a
    item["containers"]["cna"]["metrics"], pero devuelve `default`
    en vez de lanzar KeyError si algo no existe.
    """
    for key in keys:
        try:
            data = data[key]
        except (KeyError, IndexError, TypeError):
            return default
    return data


def parse_date(text: str | None) -> date | None:
    """'2021-12-10T00:00:00.000Z' -> date(2021, 12, 10). Nos quedamos con la fecha."""
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def english_description(cna: dict) -> str | None:
    """La descripción en inglés; si no hay, la primera que exista.

    Los registros rechazados no tienen "descriptions", sino "rejectedReasons".
    """
    descriptions = cna.get("descriptions") or cna.get("rejectedReasons") or []
    for d in descriptions:
        if str(d.get("lang", "")).lower().startswith("en"):
            return d.get("value")
    return descriptions[0].get("value") if descriptions else None


def _clean(value) -> str | None:
    if value is None or str(value).strip().lower() in EMPTY_VALUES:
        return None
    return str(value).strip()


def vendor_product(cna: dict) -> tuple[str | None, str | None]:
    """Fabricante y producto del primer elemento de "affected"."""
    affected = cna.get("affected") or []
    if not affected:
        return None, None
    first = affected[0]
    return _clean(first.get("vendor")), _clean(first.get("product"))


def _cvss_from_metrics(metrics) -> tuple[float | None, str | None]:
    for key, version in CVSS_KEYS:
        for metric in metrics or []:
            score = dig(metric, key, "baseScore")
            if score is not None:
                return float(score), version
    return None, None


def best_cvss(item: dict) -> tuple[float | None, str | None, str | None]:
    """Devuelve (puntuación, versión, origen).

    Primero busca en el CNA; si no hay, en cada ADP. El origen ("cna" o el
    nombre del ADP, por ejemplo "CISA-ADP") es la procedencia del dato.
    """
    score, version = _cvss_from_metrics(dig(item, "containers", "cna", "metrics"))
    if score is not None:
        return score, version, "cna"
    for adp in dig(item, "containers", "adp", default=[]) or []:
        score, version = _cvss_from_metrics(adp.get("metrics"))
        if score is not None:
            return score, version, dig(adp, "providerMetadata", "shortName", default="adp")
    return None, None, None


def cwes(item: dict) -> list[str]:
    """Todos los CWE del CNA y de los ADP, sin repetir y en orden de aparición."""
    containers = [dig(item, "containers", "cna", default={})]
    containers += dig(item, "containers", "adp", default=[]) or []
    found = []
    for container in containers:
        for problem in container.get("problemTypes") or []:
            for d in problem.get("descriptions") or []:
                cwe = d.get("cweId")
                if cwe and CWE_RE.match(cwe) and cwe not in found:
                    found.append(cwe)
    return found


# ---------------------------------------------------------------------------
# El adaptador
# ---------------------------------------------------------------------------

class CveOrgSource(Source):
    name = "cveorg"

    def __init__(self, cve_ids=None, since=None, delta=True, limit=None) -> None:
        self.cve_ids = cve_ids or []      # modo kev: la pipeline le pasa los IDs del KEV
        self.since = since                # modo delta: cursor de la ejecución anterior
        self.delta = delta
        self.limit = limit                # para pruebas: procesar solo N CVE
        self.session = make_session()
        self.raw_dir = config.RAW_DIR / self.name
        self.new_cursor = None            # la pipeline lo guarda si todo va bien
        # Contadores para el resumen final
        self.downloads = 0
        self.cache_hits = 0
        self.not_found = []
        self.failed = []

    # --- Descarga -----------------------------------------------------------

    def fetch_one(self, cve_id: str, url: str | None = None, force: bool = False) -> dict | None:
        """Una ficha: de la caché si existe; si no, de internet."""
        path = self.raw_dir / f"{cve_id}.json"
        if path.exists() and not force:
            self.cache_hits += 1
            return json.loads(path.read_text(encoding="utf-8"))

        url = url or f"{config.CVEORG_API_URL}/{cve_id}"
        response = self.session.get(url, timeout=TIMEOUT)
        if response.status_code == 404:        # no existe: lo apuntamos y seguimos
            self.not_found.append(cve_id)
            return None
        response.raise_for_status()

        self.raw_dir.mkdir(parents=True, exist_ok=True)
        path.write_bytes(response.content)     # los bytes originales, como en el KEV
        self.downloads += 1
        time.sleep(PAUSE)                      # solo esperamos si de verdad hemos ido a internet
        return response.json()

    def ids_from_delta(self) -> dict[str, str | None]:
        """CVE nuevos o modificados desde el cursor, con la URL de su ficha."""
        since = self.since
        if since is None:
            # Primera ejecución: no hay cursor, miramos solo los últimos días
            start = datetime.now(timezone.utc) - timedelta(days=FIRST_RUN_DAYS)
            since = start.strftime("%Y-%m-%dT%H:%M:%S.000Z")

        response = self.session.get(config.CVEORG_DELTALOG_URL, timeout=TIMEOUT)
        response.raise_for_status()

        changes = {}
        newest = since
        for entry in response.json():
            fetch_time = entry.get("fetchTime")
            # Las fechas ISO con el mismo formato se pueden comparar como texto:
            # "2026-11-28T10:00..." > "2026-11-27T23:00..." es correcto
            if not fetch_time or fetch_time <= since:
                continue
            newest = max(newest, fetch_time)
            for change in (entry.get("new") or []) + (entry.get("updated") or []):
                changes[change["cveId"]] = change.get("githubLink")

        self.new_cursor = newest
        print(f"[cveorg] Delta desde {since}: {len(changes)} CVE nuevos o modificados")
        return changes

    def fetch(self) -> list[dict]:
        # Diccionario {cve_id: url}. url=None significa "usa la API normal".
        targets = {cve_id: None for cve_id in self.cve_ids}
        force = set()
        if self.delta:
            delta = self.ids_from_delta()
            targets.update(delta)
            force = set(delta)          # si el delta dice que cambió, la caché ya no vale

        ids = sorted(targets)
        if self.limit:
            ids = ids[: self.limit]
        print(f"[cveorg] {len(ids)} fichas por procesar")

        items = []
        for i, cve_id in enumerate(ids, start=1):
            try:
                item = self.fetch_one(cve_id, targets[cve_id], force=cve_id in force)
            except requests.exceptions.RequestException as error:
                self.failed.append(cve_id)          # una ficha que falla no para las demás
                print(f"[cveorg] Falló {cve_id}: {error}")
                continue
            if item:
                items.append(item)
            if i % 100 == 0:
                print(f"[cveorg] {i}/{len(ids)} (descargadas {self.downloads}, de caché {self.cache_hits})")

        # Si algo falló, NO avanzamos el cursor: la próxima vez se reintentará.
        if self.failed:
            self.new_cursor = None

        print(
            f"[cveorg] Listo: {self.downloads} descargadas, {self.cache_hits} de caché, "
            f"{len(self.not_found)} no encontradas, {len(self.failed)} fallidas"
        )
        return items

    # --- Normalización ------------------------------------------------------

    def normalize(self, raw: list[dict]) -> list[Record]:
        records = []
        for item in raw:
            meta = item.get("cveMetadata") or {}
            cna = dig(item, "containers", "cna", default={}) or {}
            score, version, cvss_source = best_cvss(item)
            vendor, product = vendor_product(cna)

            records.append(Record(
                cve_id=meta.get("cveId"),
                source=self.name,
                source_id=meta.get("cveId"),
                title=_clean(cna.get("title")),
                description=english_description(cna),
                vendor=vendor,
                product=product,
                published=parse_date(meta.get("datePublished")),
                cvss_score=score,
                cvss_version=version,
                cwes=cwes(item),
                exploited=None,                # CVE.org no lo dice: None, no False
                extra={
                    "state": meta.get("state"),
                    "assigner": meta.get("assignerShortName"),
                    "date_updated": meta.get("dateUpdated"),
                    "cvss_source": cvss_source,
                },
                raw=item,
            ))
        return records