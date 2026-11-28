# Atalaya

**Vulnerabilidades explotadas, de tres fuentes en una.**

Atalaya une el catálogo [KEV de CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
la lista oficial de [CVE.org](https://www.cve.org/) y la base de datos europea
[EUVD de ENISA](https://euvd.enisa.europa.eu/) en una sola base de datos, resuelve
dónde no coinciden y lo presenta en un panel web que se actualiza solo cada día.

**Demo:** https://davidroses02.github.io/atalaya/

## Qué hace

- **Descarga** las tres fuentes con un adaptador por fuente: misma interfaz, distinto origen.
- **Normaliza** cada registro a un formato común y lo **valida** antes de guardarlo.
- **Combina** las fuentes con reglas explícitas (qué fuente manda en cada campo) y guarda
  los **conflictos**: fabricantes que no coinciden o CVSS que difieren en más de un punto.
- **Responde** preguntas que ninguna fuente responde sola, como qué vulnerabilidades
  están explotadas según la UE pero no aparecen en el KEV de CISA.
- **Avisa** por email de las explotadas nuevas, con Google Apps Script.

## Arquitectura

```text
CISA KEV ─┐
CVE.org  ─┼─ adaptadores ─ source_records ─ merge ─ vulnerabilities ─┬─ API Flask ─ panel (local)
EUVD     ─┘   (sources/)     (SQLite)                 + conflicts    └─ export ─ JSON ─ panel (GitHub Pages)
```

| Pieza | Tecnología |
| --- | --- |
| Descarga y normalización | Python, requests, pandas |
| Base de datos | SQLite, con migraciones por `PRAGMA user_version` |
| API | Flask |
| Panel | HTML, CSS y JavaScript sin frameworks, Chart.js |
| Avisos | Google Apps Script |
| Publicación diaria | GitHub Actions y GitHub Pages |

## Arrancarlo en local

```bash
python -m venv .venv
source .venv/Scripts/activate        # Windows (Git Bash); en Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env                 # y pon tu email en USER_AGENT

python -m backend.pipeline           # descarga y combina las tres fuentes
flask --app backend.app run          # API + panel en http://127.0.0.1:5000/
pytest                               # tests
```

## Decisiones de diseño

- **Lo que dijo cada fuente se guarda aparte de la versión unificada.** Cambiar las reglas
  de combinación no obliga a volver a descargar nada.
- **`None` no es `False`.** Que una fuente no diga que algo está explotado no significa que no lo esté.
- **El panel funciona con y sin API.** Pregunta por `api/health`: en local usa Flask; en
  GitHub Pages, que no ejecuta Python, lee JSON exportados.
- **Seguridad:** consultas parametrizadas, listas blancas para `ORDER BY`, `textContent`
  en vez de `innerHTML` y permisos mínimos en el workflow.

Proyecto de aprendizaje de [David Rosas](https://davidroses02.github.io/).
