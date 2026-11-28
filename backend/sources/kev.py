"""
Adaptador del catálogo KEV de CISA.

fetch()     -> descarga y guarda el catálogo (Fase 1)
normalize() -> lo convierte a Record (Fase 2)
"""
import json
from datetime import date

import pandas as pd
import requests

from backend import config
from backend.http import TIMEOUT, make_session
from backend.sources.base import Record, Source

# Columnas de texto a las que se quitan espacios sobrantes
TEXT_COLUMNS = [
    "cveID", "vendorProject", "product", "vulnerabilityName",
    "shortDescription", "requiredAction", "notes",
]

# Columnas que pueden faltar en catálogos antiguos
OPTIONAL_COLUMNS = ["forensicTriage", "notes", "cwes"]


def _clean(value):
    """Convierte los vacíos (NaN, NaT, None, texto vacío) en None."""
    if isinstance(value, (list, dict)):
        return value
    if value is None or pd.isna(value):
        return None
    if isinstance(value, str) and value.strip() == "":
        return None
    return value


class KevSource(Source):
    name = "kev"

    def __init__(self) -> None:
        self.session = make_session()
        self.raw_dir = config.RAW_DIR / self.name

    def _download(self, url: str) -> requests.Response:
        response = self.session.get(url, timeout=TIMEOUT)
        response.raise_for_status()
        return response

    def fetch(self) -> list[dict]:
        urls = [config.KEV_JSON_URL, config.KEV_FALLBACK_URL]
        response = None

        for url in urls:
            try:
                response = self._download(url)
                data = response.json()
                print(f"[kev] Descargado desde {url}")
                break
            except requests.exceptions.RequestException as error:
                print(f"[kev] Falló {url}: {error}")
                response = None

        if response is None:
            raise RuntimeError("No se pudo descargar el KEV desde ninguna URL")

        self.raw_dir.mkdir(parents=True, exist_ok=True)
        path = self.raw_dir / f"kev_{date.today().isoformat()}.json"
        path.write_bytes(response.content)
        print(f"[kev] Guardado en {path}")

        vulnerabilities = data["vulnerabilities"]
        if data.get("count") != len(vulnerabilities):
            print(f"[kev] AVISO: count={data.get('count')} pero llegaron {len(vulnerabilities)}")
        return vulnerabilities

    def normalize(self, raw: list[dict]) -> list[Record]:
        df = pd.DataFrame(raw).copy()

        # 1. Crear vacías las columnas opcionales que falten
        for col in OPTIONAL_COLUMNS:
            if col not in df.columns:
                df[col] = None

        # 2. Quitar espacios sobrantes en todas las columnas de texto a la vez
        for col in TEXT_COLUMNS:
            df[col] = df[col].str.strip()

        # 3. Fechas: de texto a fecha; las inválidas pasan a NaT sin romper
        df["dateAdded"] = pd.to_datetime(df["dateAdded"], errors="coerce").dt.date
        df["dueDate"] = pd.to_datetime(df["dueDate"], errors="coerce").dt.date

        # 4. Booleanos a partir de texto
        df["ransomware"] = df["knownRansomwareCampaignUse"].eq("Known")
        df["forensic"] = df["forensicTriage"].map({"Yes": True, "No": False})

        # 5. Una fila limpia -> un Record (zip empareja original y limpia)
        records = []
        for original, row in zip(raw, df.to_dict("records")):
            records.append(Record(
                cve_id=row["cveID"],
                source=self.name,
                source_id=row["cveID"],
                title=_clean(row["vulnerabilityName"]),
                description=_clean(row["shortDescription"]),
                vendor=_clean(row["vendorProject"]),
                product=_clean(row["product"]),
                published=None,        # el KEV no sabe cuándo se publicó el CVE
                cvss_score=None,       # el KEV no da CVSS
                cwes=row["cwes"] if isinstance(row["cwes"], list) else [],
                exploited=True,        # estar en el KEV es la prueba
                extra={
                    "date_added": _clean(row["dateAdded"]),
                    "due_date": _clean(row["dueDate"]),
                    "ransomware": bool(row["ransomware"]),
                    "forensic_triage": _clean(row["forensic"]),
                    "required_action": _clean(row["requiredAction"]),
                    "notes": _clean(row["notes"]),
                },
                raw=original,
            ))
        return records


if __name__ == "__main__":
    source = KevSource()
    records = source.normalize(source.fetch())
    print(f"[kev] {len(records)} registros normalizados")
    print(records[0])