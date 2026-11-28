"""
El contrato que cumplen todas las fuentes de Atalaya.

- Record: lo que UNA fuente dice de UN CVE, en formato común.
- Source: lo que toda fuente sabe hacer (descargar y normalizar).
- validate(): comprobación común antes de guardar nada.
"""
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import date


@dataclass
class Record:
    """Lo que UNA fuente dice de UN CVE, ya en el formato común."""
    cve_id: str                     # la clave que une las fuentes
    source: str                     # "kev" | "cveorg" | "euvd"
    source_id: str                  # el ID en esa fuente (CVE-... o EUVD-...)
    title: str | None = None
    description: str | None = None
    vendor: str | None = None
    product: str | None = None
    published: date | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None
    # Listas y diccionarios: siempre con default_factory, nunca "= []"
    cwes: list[str] = field(default_factory=list)
    # None = la fuente no dice nada. No es lo mismo que False.
    exploited: bool | None = None
    extra: dict = field(default_factory=dict)   # lo propio de cada fuente
    raw: dict = field(default_factory=dict)     # el registro original


class Source(ABC):
    """Clase base de todas las fuentes. No se puede usar directamente."""
    name: str

    @abstractmethod
    def fetch(self) -> list[dict]:
        """Descarga, guarda en data/raw/<name>/ y devuelve los registros en bruto."""

    @abstractmethod
    def normalize(self, raw: list[dict]) -> list[Record]:
        """Convierte los registros en bruto al formato común."""


# Formato oficial: CVE-, año de 4 cifras, guion y al menos 4 cifras
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def validate(records: list[Record]) -> None:
    """Lanza ValueError si algún registro incumple el contrato."""
    errors = []
    seen = set()

    for r in records:
        key = (r.source, r.cve_id)
        if key in seen:
            errors.append(f"duplicado: {r.cve_id} en {r.source}")
        seen.add(key)

        if not CVE_RE.match(r.cve_id or ""):
            errors.append(f"cve_id con formato inválido: {r.cve_id!r}")

        if r.cvss_score is not None and not 0 <= r.cvss_score <= 10:
            errors.append(f"cvss fuera de rango en {r.cve_id}: {r.cvss_score}")

    if errors:
        raise ValueError(f"{len(errors)} errores de validación. Primeros: " + "; ".join(errors[:5]))