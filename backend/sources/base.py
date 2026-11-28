"""
El contrato que cumplen todas las fuentes de Atalaya.

- Record: cómo representa Atalaya lo que UNA fuente dice de UN CVE.
- Source: lo que tiene que saber hacer cualquier fuente (descargar y normalizar).

El resto del proyecto (base de datos, merge, API) solo conoce Record.
Nunca sabe si el dato vino de CISA, de MITRE o de ENISA.
"""
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import date


@dataclass
class Record:
    """Lo que UNA fuente dice de UN CVE, ya en el formato común.

    @dataclass genera automáticamente __init__, __repr__ y __eq__ a partir
    de los campos. Te ahorra escribir una clase entera a mano.
    """
    cve_id: str                     # siempre presente: es la clave que une las fuentes
    source: str                     # "kev" | "cveorg" | "euvd"
    source_id: str                  # el ID en esa fuente (CVE-... o EUVD-...)

    # Todo lo demás es opcional: cada fuente rellena lo que sabe.
    # "str | None = None" significa: puede ser texto o None, y por defecto es None.
    title: str | None = None
    description: str | None = None
    vendor: str | None = None
    product: str | None = None
    published: date | None = None
    cvss_score: float | None = None
    cvss_version: str | None = None

    # Para listas y diccionarios NUNCA se pone "= []" como valor por defecto:
    # esa lista se compartiría entre todos los Record. default_factory crea
    # una lista nueva para cada objeto.
    cwes: list[str] = field(default_factory=list)

    # None = esta fuente no dice nada sobre explotación.
    # No es lo mismo que False ("sabemos que no está explotada").
    exploited: bool | None = None

    extra: dict = field(default_factory=dict)   # lo propio de cada fuente (plazos, EPSS...)
    raw: dict = field(default_factory=dict)     # el registro original, tal cual llegó


class Source(ABC):
    """Clase base de todas las fuentes.

    ABC (Abstract Base Class) significa que no se puede crear un Source
    directamente: solo subclases que implementen TODOS los métodos marcados
    con @abstractmethod. Si a KevSource le faltara fetch(), Python daría un
    error al intentar crearla. Es el contrato obligándote a cumplirlo.
    """
    name: str   # cada subclase pone su nombre: "kev", "cveorg", "euvd"

    @abstractmethod
    def fetch(self) -> list[dict]:
        """Descarga los datos, guarda una copia en data/raw/<name>/
        y devuelve los registros en bruto (tal como los da la fuente)."""

    @abstractmethod
    def normalize(self, raw: list[dict]) -> list[Record]:
        """Convierte los registros en bruto al formato común (Record)."""