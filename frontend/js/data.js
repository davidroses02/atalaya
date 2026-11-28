/**
 * data.js — el ÚNICO fichero que sabe de dónde salen los datos.
 *
 * Funciona de dos formas, y el resto del panel no nota la diferencia:
 *
 *   - Modo API: el panel lo sirve Flask (flask --app backend.app run).
 *     Cada búsqueda se la pide a la API y la base de datos hace el trabajo.
 *
 *   - Modo estático: el panel se sirve como ficheros sueltos (GitHub Pages o
 *     Live Server). No hay API, así que lee los JSON de data/ que genera
 *     `python -m backend.export` y filtra en el navegador.
 *
 * Cómo decide: al arrancar pregunta por "api/health". Si responde, hay API.
 */

// ---------------------------------------------------------------------------
// ¿Hay API?
// ---------------------------------------------------------------------------

let modePromise = null;

/** Devuelve "api" o "static". Solo lo comprueba una vez. */
export function getMode() {
  if (!modePromise) {
    // Ruta RELATIVA (sin "/" delante): funciona igual en la raíz de Flask
    // que en davidroses02.github.io/atalaya/
    modePromise = fetch("api/health")
      .then((res) => (res.ok ? res.json() : null))
      .then((body) => (body?.status === "ok" ? "api" : "static"))
      .catch(() => "static");   // sin red, sin servidor, JSON inválido... -> estático
  }
  return modePromise;
}

async function getJSON(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`No se pudo cargar ${url} (HTTP ${res.status})`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Datos del panel (indicadores, gráficas, estado de las fuentes)
// ---------------------------------------------------------------------------

// Cada dato tiene su dirección en la API y su fichero en el modo estático
const ENDPOINTS = {
  summary: "api/stats/summary",
  sources: "api/stats/sources",
  vendors: "api/stats/vendors?top=12&exploited=1",
  kev_by_month: "api/stats/by-month?field=kev_added&months=24",
  sync: "api/sync",
};

const cache = new Map();   // cada dato se descarga una sola vez por visita

/** Carga uno de los datos del panel: "summary", "sources", "vendors", "kev_by_month" o "sync". */
export async function load(name) {
  if (!cache.has(name)) {
    // Guardamos la PROMESA, no el resultado: si se pide dos veces a la vez, solo hay una descarga
    const promise = getMode().then((mode) =>
      getJSON(mode === "api" ? ENDPOINTS[name] : `data/${name}.json`));
    cache.set(name, promise);
  }
  return cache.get(name);
}

/** La ficha completa de un CVE, o null si no existe. */
export async function loadDetail(cveId) {
  const mode = await getMode();
  const url = mode === "api" ? `api/vulns/${encodeURIComponent(cveId)}` : `data/cve/${cveId}.json`;
  const res = await fetch(url);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`No se pudo cargar la ficha (HTTP ${res.status})`);
  return res.json();
}

// ---------------------------------------------------------------------------
// Búsqueda
// ---------------------------------------------------------------------------

/**
 * Busca vulnerabilidades con filtros, orden y paginación.
 * @returns {Promise<{ total: number, items: object[] }>}
 */
export async function searchVulns(filters) {
  const mode = await getMode();
  return mode === "api" ? searchApi(filters) : searchStatic(filters);
}

// --- Modo API: traduce los filtros del panel a parámetros de la API ---------

// El desplegable "Explotación" del panel equivale a estos parámetros de la API
const SOURCE_PARAMS = {
  exploited: { exploited: 1 },
  kev: { in_kev: 1 },
  euvd: { in_euvd: 1 },
  both: { in_kev: 1, in_euvd: 1 },
  only_euvd: { in_kev: 0, in_euvd: 1 },
};

async function searchApi({ q = "", source = "", minCvss = null, sort = "recent", page = 1, pageSize = 25 }) {
  const params = new URLSearchParams({
    sort,
    limit: pageSize,
    offset: (page - 1) * pageSize,   // la API pagina con offset; el panel, con números de página
  });
  if (q.trim()) params.set("q", q.trim());
  if (minCvss !== null) params.set("min_cvss", minCvss);
  for (const [key, value] of Object.entries(SOURCE_PARAMS[source] ?? {})) params.set(key, value);

  const data = await getJSON(`api/vulns?${params}`);
  return { total: data.total, items: data.items };
}

// --- Modo estático: filtra en el navegador ----------------------------------

const SOURCE_FILTERS = {
  exploited: (v) => v.exploited,
  kev: (v) => v.in_kev,
  euvd: (v) => v.in_euvd_exploited,
  both: (v) => v.in_kev && v.in_euvd_exploited,
  only_euvd: (v) => !v.in_kev && v.in_euvd_exploited,
};

// Cada orden es una función de comparación. Los vacíos (null) siempre al final.
const SORTS = {
  recent: (a, b) => compareDesc(a.published, b.published) || compareDesc(a.cve_id, b.cve_id),
  cvss: (a, b) => compareDesc(a.cvss_score, b.cvss_score) || compareDesc(a.cve_id, b.cve_id),
  epss: (a, b) => compareDesc(a.epss, b.epss) || compareDesc(a.cve_id, b.cve_id),
};

function compareDesc(a, b) {
  if (a === b) return 0;
  if (a === null || a === undefined) return 1;    // null después
  if (b === null || b === undefined) return -1;
  return a < b ? 1 : -1;                          // de mayor a menor
}

let staticVulns = null;

async function searchStatic({ q = "", source = "", minCvss = null, sort = "recent", page = 1, pageSize = 25 }) {
  staticVulns ??= getJSON("data/vulns.json");     // se descarga una vez y se reutiliza
  const vulns = await staticVulns;
  const text = q.trim().toLowerCase();

  const result = vulns.filter((v) => {
    if (text) {
      const haystack = `${v.cve_id} ${v.title ?? ""} ${v.vendor ?? ""} ${v.product ?? ""}`.toLowerCase();
      if (!haystack.includes(text)) return false;
    }
    if (source && SOURCE_FILTERS[source] && !SOURCE_FILTERS[source](v)) return false;
    if (minCvss !== null && !(v.cvss_score >= minCvss)) return false;   // los null no pasan
    return true;
  });

  result.sort(SORTS[sort] ?? SORTS.recent);
  const start = (page - 1) * pageSize;
  return { total: result.length, items: result.slice(start, start + pageSize) };
}
