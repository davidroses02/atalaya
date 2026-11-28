"""Fase 6: reglas de combinación entre fuentes y detección de conflictos."""
"""
Homogeneización: combina lo que dicen las tres fuentes en UNA fila por CVE.

Las reglas están escritas como DATOS (PRIORITY), no como "if" repartidos:
cambiar quién manda en un campo es cambiar una línea.

merge_one() es una función PURA: recibe datos y devuelve datos, sin tocar
la base de datos. Por eso se puede probar sin montar nada.
"""
import json
import re
from collections import defaultdict

from backend.db import now_iso

# Para cada campo, el orden de preferencia de las fuentes
PRIORITY = {
    "title":       ["cveorg", "euvd", "kev"],
    "description": ["cveorg", "euvd", "kev"],
    "vendor":      ["kev", "cveorg", "euvd"],
    "product":     ["kev", "cveorg", "euvd"],
    "published":   ["cveorg", "euvd"],
}

SOURCE_ORDER = ["kev", "cveorg", "euvd"]
CVSS_CONFLICT_THRESHOLD = 1.0

# Columnas de vulnerabilities, en el orden en que las insertamos
VULN_COLUMNS = [
    "cve_id", "title", "description", "vendor", "product", "published",
    "cvss_score", "cvss_version", "cvss_source", "cwes",
    "exploited", "in_kev", "in_euvd_exploited", "epss", "rejected",
    "sources", "updated_at",
]


# ---------------------------------------------------------------------------
# Funciones auxiliares
# ---------------------------------------------------------------------------

def pick(field: str, by_source: dict) -> tuple[object, str | None]:
    """El primer valor no vacío según PRIORITY, y de qué fuente salió."""
    for source in PRIORITY[field]:
        row = by_source.get(source)
        if row and row.get(field) not in (None, ""):
            return row[field], source
    return None, None


def _extra(row: dict | None) -> dict:
    """El JSON de extra_json como diccionario (vacío si no hay)."""
    if not row or not row.get("extra_json"):
        return {}
    return json.loads(row["extra_json"])


def _norm(text: str) -> str:
    """'Microsoft Corp.' -> 'microsoftcorp'. Para comparar nombres sin fijarse en mayúsculas ni signos."""
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _vendor_conflicts(cve_id: str, by_source: dict) -> list[dict]:
    """Compara el fabricante elegido con el de las demás fuentes."""
    chosen, chosen_source = pick("vendor", by_source)
    if not chosen:
        return []
    conflicts = []
    for source in SOURCE_ORDER:
        row = by_source.get(source)
        if source == chosen_source or not row or not row.get("vendor"):
            continue
        a, b = _norm(chosen), _norm(row["vendor"])
        if a and b and a not in b and b not in a:      # ninguno contiene al otro
            conflicts.append({
                "cve_id": cve_id, "field": "vendor",
                "source_a": chosen_source, "value_a": chosen,
                "source_b": source, "value_b": row["vendor"],
            })
    return conflicts


def _cvss_conflict(cve_id: str, by_source: dict) -> list[dict]:
    """Conflicto de CVSS entre CVE.org y EUVD, solo si usan la MISMA versión."""
    a, b = by_source.get("cveorg"), by_source.get("euvd")
    if not a or not b:
        return []
    if a.get("cvss_score") is None or b.get("cvss_score") is None:
        return []
    if a.get("cvss_version") != b.get("cvss_version"):
        return []                                   # escalas distintas: no se comparan
    if abs(a["cvss_score"] - b["cvss_score"]) <= CVSS_CONFLICT_THRESHOLD:
        return []
    return [{
        "cve_id": cve_id, "field": "cvss",
        "source_a": "cveorg", "value_a": str(a["cvss_score"]),
        "source_b": "euvd", "value_b": str(b["cvss_score"]),
    }]


# ---------------------------------------------------------------------------
# La combinación
# ---------------------------------------------------------------------------

def merge_one(cve_id: str, by_source: dict[str, dict]) -> tuple[dict, list[dict]]:
    """Una fila de vulnerabilities y la lista de conflictos de ese CVE.

    by_source es {"kev": fila, "cveorg": fila, "euvd": fila}; puede faltar cualquiera.
    """
    kev, cveorg, euvd = by_source.get("kev"), by_source.get("cveorg"), by_source.get("euvd")
    cveorg_extra, euvd_extra = _extra(cveorg), _extra(euvd)

    vuln = {"cve_id": cve_id}

    # 1. Campos simples: el primero no vacío según PRIORITY
    for field in PRIORITY:
        vuln[field], _ = pick(field, by_source)

    # 2. CVSS con su procedencia: "cveorg:cna", "cveorg:CISA-ADP" o "euvd"
    if cveorg and cveorg.get("cvss_score") is not None:
        vuln["cvss_score"] = cveorg["cvss_score"]
        vuln["cvss_version"] = cveorg.get("cvss_version")
        vuln["cvss_source"] = f"cveorg:{cveorg_extra.get('cvss_source') or 'cna'}"
    elif euvd and euvd.get("cvss_score") is not None:
        vuln["cvss_score"] = euvd["cvss_score"]
        vuln["cvss_version"] = euvd.get("cvss_version")
        vuln["cvss_source"] = "euvd"
    else:
        vuln["cvss_score"] = vuln["cvss_version"] = vuln["cvss_source"] = None

    # 3. CWE: unión sin repetidos
    cwes = []
    for source in SOURCE_ORDER:
        row = by_source.get(source)
        for cwe in ((row or {}).get("cwes") or "").split(","):
            if cwe and cwe not in cwes:
                cwes.append(cwe)
    vuln["cwes"] = ",".join(cwes) or None

    # 4. Explotación: hay evidencia si CUALQUIERA de las dos listas lo dice
    vuln["in_kev"] = int(kev is not None)
    vuln["in_euvd_exploited"] = int(bool(euvd and euvd.get("exploited") == 1))
    vuln["exploited"] = int(vuln["in_kev"] or vuln["in_euvd_exploited"])

    # 5. Lo que solo tiene una fuente
    vuln["epss"] = euvd_extra.get("epss")
    vuln["rejected"] = int(cveorg_extra.get("state") == "REJECTED")

    # 6. Trazabilidad
    vuln["sources"] = ",".join(s for s in SOURCE_ORDER if s in by_source)
    vuln["updated_at"] = now_iso()

    conflicts = _vendor_conflicts(cve_id, by_source) + _cvss_conflict(cve_id, by_source)
    return vuln, conflicts


def rebuild(conn) -> tuple[int, int]:
    """Reconstruye vulnerabilities y conflicts a partir de source_records."""
    rows = conn.execute(
        """
        SELECT cve_id, source, title, description, vendor, product, published,
               cvss_score, cvss_version, cwes, exploited, extra_json
        FROM source_records
        """
    )

    # Agrupar: {cve_id: {fuente: fila}}
    # defaultdict(dict) crea un diccionario vacío la primera vez que se usa una clave
    grouped = defaultdict(dict)
    for row in rows:
        grouped[row["cve_id"]][row["source"]] = dict(row)

    vulns, conflicts = [], []
    for cve_id, by_source in grouped.items():
        vuln, found = merge_one(cve_id, by_source)
        vulns.append(vuln)
        conflicts.extend(found)

    detected_at = now_iso()
    placeholders = ", ".join("?" for _ in VULN_COLUMNS)

    # Una sola transacción: o se reconstruye todo, o nada
    with conn:
        conn.execute("DELETE FROM vulnerabilities")
        conn.execute("DELETE FROM conflicts")
        conn.executemany(
            f"INSERT INTO vulnerabilities ({', '.join(VULN_COLUMNS)}) VALUES ({placeholders})",
            [tuple(v[c] for c in VULN_COLUMNS) for v in vulns],
        )
        conn.executemany(
            """
            INSERT INTO conflicts (cve_id, field, source_a, value_a, source_b, value_b, detected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (c["cve_id"], c["field"], c["source_a"], c["value_a"],
                 c["source_b"], c["value_b"], detected_at)
                for c in conflicts
            ],
        )

    print(f"[merge] {len(vulns)} CVE unificados, {len(conflicts)} conflictos")
    return len(vulns), len(conflicts)