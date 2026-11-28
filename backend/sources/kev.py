"""
Adaptador del catálogo KEV (Known Exploited Vulnerabilities) de CISA.

Fase 1: fetch()      -> descarga y guarda el catálogo.
Fase 2: normalize()  -> lo convierte a Record.
"""
import json
from datetime import date

import requests

from backend import config
from backend.http import TIMEOUT, make_session
from backend.sources.base import Record, Source


class KevSource(Source):
    name = "kev"

    def __init__(self) -> None:
        self.session = make_session()               # la sesión común de http.py
        self.raw_dir = config.RAW_DIR / self.name   # data/raw/kev

    def _download(self, url: str) -> requests.Response:
        """Hace la petición y lanza una excepción si la respuesta no es 2xx."""
        response = self.session.get(url, timeout=TIMEOUT)
        # raise_for_status() no hace nada si el código es 2xx, y lanza
        # requests.exceptions.HTTPError si es 4xx o 5xx.
        response.raise_for_status()
        return response

    def fetch(self) -> list[dict]:
        # Probamos primero la URL oficial y, si falla, el espejo de CISA en GitHub.
        urls = [config.KEV_JSON_URL, config.KEV_FALLBACK_URL]
        response = None

        for url in urls:
            try:
                response = self._download(url)
                data = response.json()      # también falla si lo recibido no es JSON
                print(f"[kev] Descargado desde {url}")
                break                       # ha funcionado: salimos del bucle
            except requests.exceptions.RequestException as error:
                # RequestException es la "madre" de todos los errores de requests:
                # Timeout, ConnectionError, HTTPError y JSON inválido.
                print(f"[kev] Falló {url}: {error}")
                response = None

        if response is None:
            raise RuntimeError("No se pudo descargar el KEV desde ninguna URL")

        # Guardamos los BYTES originales, no el JSON reinterpretado: es la
        # copia "de evidencia". Si la limpieza falla, repetimos sin volver a descargar.
        # data/raw/ está en .gitignore, así que en un clon nuevo la carpeta no
        # existe: parents=True crea las intermedias y exist_ok=True no falla si ya está.
        self.raw_dir.mkdir(parents=True, exist_ok=True)
        path = self.raw_dir / f"kev_{date.today().isoformat()}.json"
        path.write_bytes(response.content)
        print(f"[kev] Guardado en {path}")

        vulnerabilities = data["vulnerabilities"]

        # Comprobación de coherencia: el catálogo dice cuántas entradas tiene.
        if data.get("count") != len(vulnerabilities):
            print(f"[kev] AVISO: count={data.get('count')} pero llegaron {len(vulnerabilities)}")

        return vulnerabilities

    def normalize(self, raw: list[dict]) -> list[Record]:
        raise NotImplementedError("Se implementa en la Fase 2")


# Este bloque solo se ejecuta si lanzas el fichero directamente
# (python -m backend.sources.kev), no cuando otro fichero lo importa.
if __name__ == "__main__":
    vulns = KevSource().fetch()
    print(f"[kev] {len(vulns)} vulnerabilidades. Primera: {vulns[0]['cveID']}")