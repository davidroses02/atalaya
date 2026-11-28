/**
 * main.js — arranca el panel y gestiona las dos vistas:
 *   #/              -> el panel (indicadores, gráficas y buscador)
 *   #/cve/CVE-...   -> la ficha de un CVE
 *
 * REGLA DE SEGURIDAD: todo texto que viene de los datos se pinta con
 * textContent, NUNCA con innerHTML. Las descripciones vienen de tres fuentes
 * externas; si una trajera HTML o un <script>, con innerHTML se ejecutaría (XSS).
 */
import { getMode, load, loadDetail, searchVulns } from "./data.js";
import { renderMonths, renderSources, renderVendors, sourcesLabel } from "./charts.js";

const PAGE_SIZE = 25;
const CVE_RE = /^CVE-\d{4}-\d{4,}$/;

// ---------------------------------------------------------------------------
// Formato de números y fechas en español
// ---------------------------------------------------------------------------
const numberFmt = new Intl.NumberFormat("es-ES");
const dateFmt = new Intl.DateTimeFormat("es-ES", { day: "numeric", month: "short", year: "numeric" });
const dateTimeFmt = new Intl.DateTimeFormat("es-ES", { dateStyle: "medium", timeStyle: "short" });

const fmtNumber = (n) => (n === null || n === undefined ? "–" : numberFmt.format(n));
const fmtDate = (iso) => (iso ? dateFmt.format(new Date(`${iso.slice(0, 10)}T00:00:00`)) : "–");
const fmtDateTime = (iso) => (iso ? dateTimeFmt.format(new Date(iso)) : "–");
const fmtCvss = (n) => (n === null || n === undefined ? "–" : n.toFixed(1));
const fmtEpss = (n) => (n === null || n === undefined ? "–" : `${n.toLocaleString("es-ES", { maximumFractionDigits: 1 })} %`);

// ---------------------------------------------------------------------------
// Utilidad para crear elementos de forma segura
// ---------------------------------------------------------------------------

/** el("td", "num", "9.8") crea <td class="num">9.8</td>. El texto siempre va por textContent. */
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function badge(text, kind) {
  return el("span", `badge badge--${kind}`, text);
}

/** Muestra un mensaje de error en un contenedor, en vez de dejarlo en blanco. */
function showError(container, message) {
  container.replaceChildren(el("p", "error", message));
}

// ---------------------------------------------------------------------------
// Vista 1: el panel
// ---------------------------------------------------------------------------

async function renderDashboard() {
  try {
    // Promise.all lanza las cinco descargas A LA VEZ y espera a que terminen todas
    const [summary, sources, months, vendors, sync] = await Promise.all([
      load("summary"), load("sources"), load("kev_by_month"), load("vendors"), load("sync"),
    ]);

    // Indicamos de dónde salen los datos: útil para saber si estás viendo la API o la exportación
    const origin = (await getMode()) === "api" ? "en vivo desde la API" : "exportados";
    document.getElementById("generated").textContent = `Datos del ${fmtDateTime(summary.generated_at)}, ${origin}`;
    document.getElementById("kpi-total").textContent = fmtNumber(summary.total);
    document.getElementById("kpi-exploited").textContent = fmtNumber(summary.exploited);
    document.getElementById("kpi-only-euvd").textContent = fmtNumber(summary.only_euvd);
    document.getElementById("kpi-critical").textContent = fmtNumber(summary.exploited_critical);

    renderSync(sync);
    renderSources(sources);
    renderMonths(months);
    renderVendors(vendors);
  } catch (error) {
    console.error(error);
    document.getElementById("generated").textContent =
      "No se han podido cargar los datos. ¿Has ejecutado python -m backend.export?";
  }
}

function renderSync(rows) {
  const names = { kev: "CISA KEV", cveorg: "CVE.org", euvd: "EUVD (ENISA)" };
  const list = document.getElementById("sync-list");
  list.replaceChildren(
    ...rows.map((s) => {
      const ok = s.last_status === "ok";
      const item = el("li", `sync__item ${ok ? "is-ok" : "is-error"}`);
      item.append(
        el("span", "sync__name", names[s.source] ?? s.source),
        el("span", "sync__detail", `${fmtNumber(s.records)} registros · ${fmtDateTime(s.last_success)}`),
        el("span", "sync__status", ok ? "Correcta" : "Con errores"),   // el estado nunca va solo en color
      );
      return item;
    }),
  );
}

// --- Buscador ---------------------------------------------------------------

const form = document.getElementById("filters");
let currentPage = 1;
let lastRequest = 0;   // para descartar respuestas que llegan tarde (ver renderResults)

/** Lee los filtros de la URL (?q=...&source=...) para que una búsqueda se pueda compartir. */
function readFiltersFromUrl() {
  const params = new URLSearchParams(location.search);
  for (const field of form.elements) {
    if (field.name) field.value = params.get(field.name) ?? (field.tagName === "SELECT" ? field.options[0].value : "");
  }
  currentPage = Math.max(1, Number(params.get("page")) || 1);
}

/** Guarda los filtros en la URL sin recargar la página. */
function writeFiltersToUrl() {
  const params = new URLSearchParams();
  for (const field of form.elements) {
    if (field.name && field.value) params.set(field.name, field.value);
  }
  if (currentPage > 1) params.set("page", currentPage);
  const query = params.toString();
  history.replaceState(null, "", `${location.pathname}${query ? `?${query}` : ""}${location.hash}`);
}

async function renderResults() {
  const tbody = document.getElementById("results");
  const count = document.getElementById("results-count");
  // Si escribes rápido, pueden salir varias peticiones a la API y volver
  // desordenadas. Numeramos cada una y solo pintamos la última.
  const requestId = ++lastRequest;
  try {
    const minCvss = form.min_cvss.value === "" ? null : Number(form.min_cvss.value);
    // searchVulns decide si pregunta a la API o filtra el JSON exportado
    const { total, items } = await searchVulns({
      q: form.q.value,
      source: form.source.value,
      minCvss,
      sort: form.sort.value,
      page: currentPage,
      pageSize: PAGE_SIZE,
    });
    if (requestId !== lastRequest) return;   // ha llegado una búsqueda más nueva: esta ya no vale

    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    if (currentPage > pages) {          // por si la URL traía una página que ya no existe
      currentPage = pages;
      return renderResults();
    }

    const first = total === 0 ? 0 : (currentPage - 1) * PAGE_SIZE + 1;
    const last = Math.min(currentPage * PAGE_SIZE, total);
    count.textContent = total === 0
      ? "Ninguna vulnerabilidad cumple los filtros. Prueba a quitar alguno."
      : `${fmtNumber(first)}–${fmtNumber(last)} de ${fmtNumber(total)} ${total === 1 ? "vulnerabilidad" : "vulnerabilidades"}`;

    tbody.replaceChildren(...items.map(rowFor));

    document.getElementById("page-info").textContent = `Página ${currentPage} de ${pages}`;
    document.getElementById("prev").disabled = currentPage <= 1;
    document.getElementById("next").disabled = currentPage >= pages;
    writeFiltersToUrl();
  } catch (error) {
    console.error(error);
    showError(tbody, "No se ha podido cargar el listado.");
    count.textContent = "";
  }
}

function rowFor(v) {
  const tr = el("tr");

  const idCell = el("td", "mono");
  const link = el("a", "", v.cve_id);
  link.href = `#/cve/${v.cve_id}`;
  idCell.append(link);

  const what = el("td");
  what.append(el("span", "strong", v.vendor ?? "Sin fabricante"));
  if (v.product) what.append(el("span", "soft", ` ${v.product}`));

  // Las etiquetas van en un <span> dentro de la celda: si la propia celda
  // fuera flex, dejaría de comportarse como celda de tabla y se descuadraría
  const exploited = el("td");
  const tags = el("span", "badges");
  if (v.in_kev) tags.append(badge("CISA", "kev"));
  if (v.in_euvd_exploited) tags.append(badge("UE", "euvd"));
  if (!v.exploited) tags.append(el("span", "soft", "Sin evidencia"));
  exploited.append(tags);

  tr.append(
    idCell,
    what,
    el("td", "nowrap", fmtDate(v.published)),
    el("td", "num", fmtCvss(v.cvss_score)),
    el("td", "num", fmtEpss(v.epss)),
    exploited,
  );
  return tr;
}

/** Espera a que el usuario deje de escribir antes de buscar (aquí, 250 ms). */
function debounce(fn, ms) {
  let timer;
  return (...args) => {
    clearTimeout(timer);
    timer = setTimeout(() => fn(...args), ms);
  };
}

function setupSearch() {
  readFiltersFromUrl();
  const restart = () => { currentPage = 1; renderResults(); };

  form.q.addEventListener("input", debounce(restart, 250));
  form.addEventListener("change", (event) => { if (event.target.name !== "q") restart(); });
  form.addEventListener("submit", (event) => event.preventDefault());   // Enter no recarga la página

  document.getElementById("prev").addEventListener("click", () => { currentPage -= 1; renderResults(); });
  document.getElementById("next").addEventListener("click", () => { currentPage += 1; renderResults(); });
}

// ---------------------------------------------------------------------------
// Vista 2: la ficha de un CVE
// ---------------------------------------------------------------------------

const SOURCE_TITLES = { kev: "CISA KEV", cveorg: "CVE.org", euvd: "EUVD (ENISA)" };
const SOURCE_ORDER = ["kev", "cveorg", "euvd"];

/** "cveorg:cna" -> "el CNA en CVE.org"; "cveorg:CISA-ADP" -> "CISA-ADP en CVE.org"; "euvd" -> "la EUVD" */
function cvssOrigin(origin) {
  if (!origin) return "";
  if (origin === "euvd") return "la EUVD";
  const [, who] = origin.split(":");
  return who === "cna" ? "el CNA en CVE.org" : `${who} en CVE.org`;
}

async function renderDetail(cveId) {
  const container = document.getElementById("detail");
  container.replaceChildren(el("p", "soft", "Cargando ficha…"));

  // Validamos el ID ANTES de usarlo para construir una URL
  if (!CVE_RE.test(cveId)) {
    showError(container, `"${cveId}" no es un identificador CVE válido.`);
    return;
  }

  let data;
  try {
    data = await loadDetail(cveId);
  } catch (error) {
    console.error(error);
    showError(container, "No se ha podido cargar la ficha.");
    return;
  }
  if (!data) {
    showError(container, `${cveId} no está en Atalaya.`);
    return;
  }

  const v = data.vulnerability;
  document.title = `${v.cve_id} · Atalaya`;

  // --- Cabecera ---
  const header = el("header", "detail__header");
  header.append(el("h1", "mono", v.cve_id));
  if (v.title) header.append(el("p", "detail__title", v.title));
  const badges = el("p", "badges");
  if (v.in_kev) badges.append(badge("Explotada según CISA", "kev"));
  if (v.in_euvd_exploited) badges.append(badge("Explotada según la UE", "euvd"));
  if (!v.exploited) badges.append(badge("Sin evidencia de explotación", "neutral"));
  header.append(badges);

  // --- Datos unificados ---
  const facts = el("dl", "facts");
  const addFact = (label, value) => facts.append(el("dt", "", label), el("dd", "", value));
  addFact("Fabricante", v.vendor ?? "–");
  addFact("Producto", v.product ?? "–");
  addFact("Publicado", fmtDate(v.published));
  addFact("CVSS", v.cvss_score === null ? "–" : `${fmtCvss(v.cvss_score)} (v${v.cvss_version}, según ${cvssOrigin(v.cvss_source)})`);
  addFact("EPSS", fmtEpss(v.epss));
  addFact("CWE", v.cwes ? v.cwes.split(",").join(", ") : "–");
  addFact("Fuentes", sourcesLabel(v.sources));

  const description = el("p", "detail__description", v.description ?? "Sin descripción.");

  const external = el("p", "detail__links");
  const cveLink = el("a", "", "Ver en CVE.org");
  cveLink.href = `https://www.cve.org/CVERecord?id=${encodeURIComponent(v.cve_id)}`;
  cveLink.rel = "noopener";
  external.append(cveLink);

  container.replaceChildren(header, facts, description, external, comparison(data), kevBox(data), conflictsBox(data));
}

/** Tabla comparativa: una columna por fuente, una fila por campo. */
function comparison(data) {
  const present = SOURCE_ORDER.filter((s) => data.sources[s]);
  const conflictFields = new Set(data.conflicts.map((c) => c.field));

  const section = el("section", "detail__section");
  section.append(el("h2", "", "Qué dice cada fuente"));

  const wrap = el("div", "table-wrap");
  const table = el("table", "table table--compare");
  const headRow = el("tr");
  headRow.append(el("th", "", ""), ...present.map((s) => el("th", "", SOURCE_TITLES[s])));
  table.append(el("thead"));
  table.tHead.append(headRow);

  const rows = [
    ["ID en la fuente", "source_id", (r) => r.source_id],
    ["Fabricante", "vendor", (r) => r.vendor],
    ["Producto", "product", (r) => r.product],
    ["Publicado", "published", (r) => (r.published ? fmtDate(r.published) : null)],
    ["CVSS", "cvss", (r) => (r.cvss_score === null ? null : `${fmtCvss(r.cvss_score)} (v${r.cvss_version})`)],
    ["Explotada", "exploited", (r) => (r.exploited === null ? "No lo indica" : r.exploited ? "Sí" : "No")],
  ];

  const tbody = el("tbody");
  for (const [label, field, getter] of rows) {
    const tr = el("tr");
    if (conflictFields.has(field)) tr.className = "is-conflict";
    tr.append(el("th", "", label));
    for (const source of present) tr.append(el("td", "", getter(data.sources[source]) ?? "–"));
    tbody.append(tr);
  }
  table.append(tbody);
  wrap.append(table);
  section.append(wrap);

  if (conflictFields.size) {
    section.append(el("p", "soft", "Las filas marcadas son campos en los que las fuentes no coinciden."));
  }
  return section;
}

/** Lo que solo aporta el KEV: plazos, ransomware y acción requerida. */
function kevBox(data) {
  const kev = data.sources.kev;
  if (!kev) return el("div");
  const extra = kev.extra ?? {};
  const section = el("section", "detail__section");
  section.append(el("h2", "", "Lo que añade el KEV de CISA"));
  const facts = el("dl", "facts");
  const addFact = (label, value) => facts.append(el("dt", "", label), el("dd", "", value));
  addFact("Añadida al KEV", fmtDate(extra.date_added));
  addFact("Plazo de parcheo", fmtDate(extra.due_date));
  addFact("Usada en ransomware", extra.ransomware ? "Sí, conocido" : "No consta");
  addFact("Acción requerida", extra.required_action ?? "–");
  section.append(facts);
  return section;
}

function conflictsBox(data) {
  if (!data.conflicts.length) return el("div");
  const section = el("section", "detail__section");
  section.append(el("h2", "", "Conflictos entre fuentes"));
  const list = el("ul", "conflicts");
  for (const c of data.conflicts) {
    const field = c.field === "cvss" ? "CVSS" : "Fabricante";
    list.append(el("li", "",
      `${field}: ${SOURCE_TITLES[c.source_a]} dice "${c.value_a}" y ${SOURCE_TITLES[c.source_b]} dice "${c.value_b}".`));
  }
  section.append(list);
  return section;
}

// ---------------------------------------------------------------------------
// Rutas por hash: el panel o la ficha
// ---------------------------------------------------------------------------

function route() {
  const match = location.hash.match(/^#\/cve\/(.+)$/);
  const dashboard = document.getElementById("view-dashboard");
  const detail = document.getElementById("view-detail");

  if (match) {
    dashboard.hidden = true;
    detail.hidden = false;
    renderDetail(decodeURIComponent(match[1]).toUpperCase());
    window.scrollTo(0, 0);
  } else {
    detail.hidden = true;
    dashboard.hidden = false;
    document.title = "Atalaya · Vulnerabilidades explotadas";
  }
}

// ---------------------------------------------------------------------------
// Arranque
// ---------------------------------------------------------------------------
window.addEventListener("hashchange", route);
setupSearch();
renderDashboard();
renderResults();
route();
