# Atalaya

Recopilador de vulnerabilidades que une tres fuentes (CISA KEV, CVE.org y la
EUVD de ENISA) en una sola base de datos y un panel web.

> En construcción. Proyecto de aprendizaje: Python, SQLite, Flask, JavaScript y Apps Script.

## Arrancarlo en local

```bash
python -m venv .venv
source .venv/Scripts/activate      # Windows (Git Bash)
# source .venv/bin/activate        # Linux / macOS
pip install -r requirements.txt
cp .env.example .env               # y pon tu email en USER_AGENT
```
