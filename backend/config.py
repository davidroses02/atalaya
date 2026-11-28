"""
Configuración de Atalaya.

Lee el fichero .env (que NUNCA se sube a git) y expone las rutas y URLs
que usa el resto del proyecto. Cualquier otro fichero hace:

    from backend import config
    print(config.DB_PATH)

en vez de leer variables de entorno por su cuenta. Así, si algo cambia,
solo se toca aquí.
"""
import os
from pathlib import Path

from dotenv import load_dotenv

# __file__ es la ruta de ESTE fichero: ...\atalaya\backend\config.py
# .resolve() la hace absoluta, el primer .parent sube a backend\ y el segundo a atalaya\
BASE_DIR = Path(__file__).resolve().parent.parent

# Carga las variables del .env en el entorno del proceso.
# Si una variable YA existe en el sistema (por ejemplo, en GitHub Actions en la Fase 10),
# load_dotenv no la pisa: el entorno real tiene prioridad sobre el fichero.
load_dotenv(BASE_DIR / ".env")


def _path(env_name: str, default: str) -> Path:
    """Lee una ruta del .env y la devuelve como ruta absoluta.

    Si en el .env pone una ruta relativa (data/atalaya.db), la cuelga de BASE_DIR.
    Si pone una absoluta (C:\\datos\\atalaya.db), la respeta tal cual.
    """
    path = Path(os.getenv(env_name, default))
    return path if path.is_absolute() else BASE_DIR / path


# --- Fuentes de datos ------------------------------------------------------
# os.getenv(NOMBRE, valor_por_defecto): si la variable no existe en el .env,
# usa el valor por defecto en vez de devolver None y romper más adelante.
KEV_JSON_URL = os.getenv(
    "KEV_JSON_URL",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
)
KEV_FALLBACK_URL = os.getenv(
    "KEV_FALLBACK_URL",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
CVEORG_API_URL = os.getenv("CVEORG_API_URL", "https://cveawg.mitre.org/api/cve")
CVEORG_DELTALOG_URL = os.getenv(
    "CVEORG_DELTALOG_URL",
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/deltaLog.json",
)
EUVD_API_URL = os.getenv("EUVD_API_URL", "https://euvdservices.enisa.europa.eu/api")

# --- Identificación --------------------------------------------------------
USER_AGENT = os.getenv("USER_AGENT", "atalaya/0.1")

# --- Rutas locales ---------------------------------------------------------
DB_PATH = _path("DB_PATH", "data/atalaya.db")   # base de datos SQLite
RAW_DIR = _path("RAW_DIR", "data/raw")          # descargas tal cual llegan
