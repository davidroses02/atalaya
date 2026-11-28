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

## Fase 5 · EUVD

## Fase 6 · Homogeneización

## Fase 7 · API

## Fase 8 · Panel web

## Fase 9 · Apps Script

## Fase 10 · Automatizar y publicar

## Retrospectiva
