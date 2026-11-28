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

## Fase 6 · Homogeneización

## Fase 7 · API

## Fase 8 · Panel web

## Fase 9 · Apps Script

## Fase 10 · Automatizar y publicar

## Retrospectiva
