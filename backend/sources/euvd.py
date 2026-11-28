"""Fase 5: adaptador de la EUVD de ENISA."""
"""
Adaptador de la EUVD (European Vulnerability Database) de ENISA.

Descarga TODAS las vulnerabilidades marcadas como explotadas, página a página,
y las enlaza con su CVE a través del campo "aliases".

No usa cursor: son unas 1.800, unas 20 páginas, así que se descarga
todo en cada ejecución. Más simple y siempre al día.
"""
import re
import time
from datetime import date, datetime

from backend import config
from backend.http import TIMEOUT, make_session
from backend.sources.base import CVE_RE, Record, Source

PAGE_SIZE = 100
MAX_PAGES = 200      # tope de seguridad: si algo va mal, nunca más de 200 peticiones
PAUSE = 0.5          # segundos entre páginas

# Meses escritos a mano. strptime("%b") depende del idioma del sistema:
# en un Windows en español podría no entender "Oct".
MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}
# "Oct 13, 2026, 7:01:26 PM" -> mes, día, año, hora, minuto, segundo, AM/PM
EUVD_DATE_RE = re.compile(r"^(\w{3}) (\d{1,2}), (\d{4}), (\d{1,2}):(\d{2}):(\d{2}) (AM|PM)$")


# ---------------------------------------------------------------------------
# Funciones auxiliares
# ---------------------------------------------------------------------------

def parse_euvd_date(text: str | None) -> datetime | None:
    """Convierte el formato de fecha de la EUVD en datetime. None si no se entiende."""
    if not text:
        return None
    match = EUVD_DATE_RE.match(text.strip())
    if not match:
        return None
    month_name, day, year, hour, minute, second, am_pm = match.groups()
    month = MONTHS.get(month_name)
    if month is None:
        return None
    # Reloj de 12 horas a 24: 12 AM es medianoche (0 h) y 12 PM es mediodía (12 h)
    hour = int(hour) % 12 + (12 if am_pm == "PM" else 0)
    return datetime(int(year), month, int(day), hour, int(minute), int(second))


def split_aliases(text: str | None) -> tuple[list[str], list[str]]:
    """Separa el campo aliases en (lista de CVE, lista de otros IDs como GHSA)."""
    if not text:
        return [], []
    ids = [line.strip() for line in str(text).splitlines() if line.strip()]
    cves = [i for i in ids if CVE_RE.match(i)]
    others = [i for i in ids if not CVE_RE.match(i)]
    # dict.fromkeys quita duplicados manteniendo el orden original
    return list(dict.fromkeys(cves)), others


def vendor_product(item: dict) -> tuple[str | None, str | None]:
    """El primer fabricante y el primer producto de la ficha."""
    vendors = item.get("enisaIdVendor") or []
    products = item.get("enisaIdProduct") or []
    vendor = (vendors[0].get("vendor") or {}).get("name") if vendors else None
    product = (products[0].get("product") or {}).get("name") if products else None
    return vendor, product


def _score(value) -> float | None:
    """baseScore como número, o None si falta o no es válido."""
    if isinstance(value, (int, float)) and 0 <= value <= 10:
        return float(value)
    return None


# ---------------------------------------------------------------------------
# El adaptador
# ---------------------------------------------------------------------------

class EuvdSource(Source):
    name = "euvd"

    def __init__(self, limit=None, session=None) -> None:
        self.limit = limit
        # La sesión se puede pasar desde fuera: los tests usan una sesión FALSA
        # que no sale a internet. Si no se pasa, se crea la normal.
        self.session = session or make_session()
        self.raw_dir = config.RAW_DIR / self.name
        self.skipped_no_cve = 0
        self.duplicates = 0

    def _save_page(self, page: int, content: bytes) -> None:
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        path = self.raw_dir / f"euvd_{date.today().isoformat()}_p{page:03d}.json"
        path.write_bytes(content)

    def paginate(self, params: dict):
        """Generador: entrega los elementos de uno en uno, página a página.

        Tres condiciones de parada, por si la API no se porta bien:
        1. Una página sin elementos nuevos (vacía, o repetida porque la API ignora "page").
        2. Ya tenemos tantos elementos como dice "total".
        3. MAX_PAGES, el tope de seguridad.
        """
        seen = set()
        total = None
        for page in range(MAX_PAGES):
            response = self.session.get(
                f"{config.EUVD_API_URL}/search",
                params={**params, "page": page, "size": PAGE_SIZE},   # {**a, ...} copia y añade claves
                timeout=TIMEOUT,
            )
            response.raise_for_status()
            self._save_page(page, response.content)
            data = response.json()

            total = data.get("total", total)
            items = data.get("items") or []
            new_items = [it for it in items if it.get("id") not in seen]
            if not new_items:
                print(f"[euvd] Página {page} sin elementos nuevos: fin")
                return

            for item in new_items:
                seen.add(item.get("id"))
                yield item      # entrega UN elemento y se pausa hasta que pidan el siguiente

            print(f"[euvd] Página {page}: {len(seen)}/{total}")
            if total is not None and len(seen) >= total:
                return
            time.sleep(PAUSE)

        print(f"[euvd] AVISO: alcanzado el tope de {MAX_PAGES} páginas")

    def fetch(self) -> list[dict]:
        items = []
        for item in self.paginate({"exploited": "true"}):
            items.append(item)
            if self.limit and len(items) >= self.limit:
                break       # al salir del bucle, el generador deja de pedir páginas
        print(f"[euvd] {len(items)} explotadas descargadas")
        return items

    def normalize(self, raw: list[dict]) -> list[Record]:
        by_cve: dict[str, Record] = {}     # un Record por CVE: así no hay duplicados

        for item in raw:
            cves, others = split_aliases(item.get("aliases"))
            if not cves:
                self.skipped_no_cve += 1   # sin CVE no podemos enlazarlo con las otras fuentes
                continue

            published = parse_euvd_date(item.get("datePublished"))
            updated = parse_euvd_date(item.get("dateUpdated"))
            exploited_since = parse_euvd_date(item.get("exploitedSince"))
            vendor, product = vendor_product(item)

            for cve_id in cves:
                record = Record(
                    cve_id=cve_id,
                    source=self.name,
                    source_id=item.get("id"),
                    title=None,                         # la EUVD no tiene título
                    description=item.get("description") or None,
                    vendor=vendor,
                    product=product,
                    published=published.date() if published else None,
                    cvss_score=_score(item.get("baseScore")),
                    cvss_version=item.get("baseScoreVersion") or None,
                    cwes=[],                            # la EUVD no da CWE
                    exploited=True if exploited_since else None,
                    extra={
                        "euvd_id": item.get("id"),
                        "epss": item.get("epss"),       # en porcentaje: 1.51 = 1,51 %
                        "exploited_since": exploited_since.isoformat() if exploited_since else None,
                        "date_updated": updated.isoformat() if updated else None,
                        "base_score_vector": item.get("baseScoreVector") or None,
                        "assigner": item.get("assigner"),
                        "other_aliases": others,
                    },
                    raw=item,
                )

                previous = by_cve.get(cve_id)
                if previous is None:
                    by_cve[cve_id] = record
                else:
                    # El mismo CVE en dos EUVD: nos quedamos con el más reciente.
                    # Las fechas ISO se comparan bien como texto; "" para las que faltan.
                    self.duplicates += 1
                    if (record.extra["date_updated"] or "") > (previous.extra["date_updated"] or ""):
                        by_cve[cve_id] = record

        print(f"[euvd] {len(by_cve)} CVE; {self.skipped_no_cve} sin CVE; {self.duplicates} duplicados resueltos")
        return list(by_cve.values())
    