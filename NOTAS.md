# Notas de aprendizaje

Lo que aprendo, lo que me cuesta y las decisiones que tomo en cada fase.

## Fase 0 · Entorno

## Fase 1 · KEV: contrato y descarga

## Fase 2 · KEV: explorar y normalizar

### Mapeo KEV → Record

| Campo de Record | Campo del KEV | Nota |
| --- | --- | --- |
| cve_id, source_id | cveID | En el KEV son el mismo valor |
| title | vulnerabilityName | |
| description | shortDescription | |
| vendor | vendorProject | Nombres revisados por CISA |
| product | product | |
| published | (ninguno) | dateAdded es cuándo lo añadió CISA, NO cuándo se publicó el CVE |
| cvss_score | (ninguno) | El KEV no da CVSS |
| cwes | cwes | Lista; puede venir vacía |
| exploited | siempre True | Estar en el KEV es la prueba de explotación |
| extra | dateAdded, dueDate, knownRansomwareCampaignUse, forensicTriage, requiredAction, notes | Lo que solo tiene el KEV |

## Fase 3 · Base de datos y pipeline

## Fase 4 · CVE.org

### Mapeo CVE.org → Record

| Campo de Record | De dónde sale | Nota |
| --- | --- | --- |
| cve_id, source_id | cveMetadata.cveId | |
| title | containers.cna.title | Muchos CNA no lo ponen |
| description | containers.cna.descriptions[] | La que tenga lang "en" |
| vendor, product | containers.cna.affected[0] | "n/a" se convierte en None |
| published | cveMetadata.datePublished | Solo la fecha, sin la hora |
| cvss_score, cvss_version | metrics del CNA; si no hay, de los ADP | Prioridad: 4.0 > 3.1 > 3.0 > 2.0 |
| cwes | problemTypes del CNA y de los ADP | Unión, sin repetidos |
| exploited | siempre None | CVE.org no dice si algo está explotado |
| extra | state, assigner, date_updated, cvss_source | cvss_source dice de dónde sale el CVSS |

## Fase 5 · EUVD

### Mapeo EUVD → Record

| Campo de Record | De dónde sale | Nota |
| --- | --- | --- |
| cve_id | aliases | Solo los que cumplen el formato CVE; uno o varios |
| source_id | id | EUVD-AAAA-NNNNN |
| description | description | |
| vendor, product | enisaIdVendor[0], enisaIdProduct[0] | |
| published | datePublished | Texto en inglés: "Oct 13, 2026, 7:01:26 PM" |
| cvss_score, cvss_version | baseScore, baseScoreVersion | |
| cwes | (ninguno) | La EUVD no da CWE |
| exploited | exploitedSince | True si tiene valor; None si no |
| extra | euvd_id, epss, exploited_since, date_updated, base_score_vector, assigner, other_aliases | epss viene en porcentaje (0 a 100) |

Reglas:
- Sin CVE en aliases: no entra (se cuenta).
- Varios CVE: un Record por cada CVE, todos con el mismo EUVD.
- Un CVE en varios EUVD: gana el actualizado más recientemente.

## Fase 6 · Homogeneización

### Reglas de combinación

| Campo | Regla | Por qué |
| --- | --- | --- |
| title, description | CVE.org, si no EUVD, si no KEV | CVE.org es el registro oficial |
| vendor, product | KEV, si no CVE.org, si no EUVD | CISA revisa y unifica los nombres |
| published | CVE.org, si no EUVD | El KEV no tiene fecha de publicación |
| cvss | CVE.org (CNA o ADP), si no EUVD | Se guarda también de dónde sale (cvss_source) |
| cwes | Unión de todas las fuentes | Se complementan, no se contradicen |
| exploited | 1 si KEV o EUVD lo marcan; si no, 0 | 0 = "sin evidencia", no "seguro" |
| epss | EUVD | Solo la tiene ella |
| rejected | 1 si CVE.org dice REJECTED | Se ocultan por defecto en la API |

### Cuándo hay conflicto
- CVSS: solo si las dos fuentes usan la MISMA versión y difieren en más de 1 punto.
  Un 9.8 en CVSS 3.1 y un 8.7 en CVSS 4.0 no se contradicen: son escalas distintas.
- Fabricante: si los nombres normalizados no coinciden y ninguno contiene al otro
  ("Microsoft" y "Microsoft Corporation" NO es conflicto).

## Fase 7 · API

## Fase 8 · Panel web

## Fase 9 · Apps Script

## Fase 10 · Automatizar y publicar

## Retrospectiva
