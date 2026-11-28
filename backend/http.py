"""
Sesión HTTP común de Atalaya.

TODAS las peticiones del proyecto salen de make_session(). Así el User-Agent,
los reintentos y la cortesía con las APIs se configuran en un único sitio.
Si mañana una fuente exige una cabecera nueva, se añade aquí y vale para todo.
"""
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from backend import config

# Segundos máximos esperando respuesta. Sin timeout, requests puede quedarse
# colgado para siempre si el servidor no contesta.
# OJO: requests NO lo aplica solo; hay que pasarlo en cada llamada:
#     session.get(url, timeout=TIMEOUT)
TIMEOUT = 30

# Códigos HTTP que merece la pena reintentar, porque suelen ser pasajeros:
#   429 Too Many Requests -> vamos demasiado rápido; esperando se arregla.
#   500, 502, 503, 504    -> fallo del servidor o de un intermediario.
# Los 4xx como 403 (prohibido) o 404 (no existe) NO se reintentan:
# el problema es nuestra petición, y repetirla igual no cambia nada.
RETRY_STATUSES = (429, 500, 502, 503, 504)


def make_session() -> requests.Session:
    """Crea una sesión HTTP lista para hablar con las fuentes."""
    # Una Session reutiliza la conexión TCP/TLS entre peticiones al mismo servidor.
    # Al descargar 1.750 fichas de CVE.org (Fase 4), eso se nota mucho en velocidad.
    session = requests.Session()

    # Cabeceras que se envían en TODAS las peticiones de esta sesión.
    session.headers["User-Agent"] = config.USER_AGENT

    retry = Retry(
        total=3,                           # hasta 3 reintentos (4 intentos en total)
        backoff_factor=1,                  # espera creciente entre reintentos: 0 s, 2 s, 4 s
        status_forcelist=RETRY_STATUSES,   # solo reintenta estos códigos
        allowed_methods=("GET", "HEAD"),   # solo lecturas: repetir un POST podría duplicar datos
        respect_retry_after_header=True,   # si el servidor responde "Retry-After: 30", espera 30 s
        raise_on_status=False,             # al agotar los reintentos, devuelve la última respuesta
                                           # y deja que response.raise_for_status() decida
    )

    # Un "adaptador" es la pieza que realmente hace la conexión.
    # mount() le dice a la sesión: para toda URL que empiece por este prefijo,
    # usa este adaptador (y por tanto esta política de reintentos).
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("https://", adapter)
    session.mount("http://", adapter)

    return session