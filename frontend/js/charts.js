/**
 * charts.js — las tres gráficas del panel, con Chart.js.
 *
 * Chart.js se carga en index.html como script normal, así que aquí está
 * disponible como variable global `Chart`.
 *
 * Las tres son de UNA sola serie: un solo color, sin leyenda (el título de la
 * tarjeta ya dice qué es). Al pasar el ratón por una barra se ve su valor exacto.
 */

const charts = {};   // guardamos cada gráfica para poder destruirla antes de redibujar

// Leemos los colores de las variables CSS: así el diseño se cambia solo en styles.css
const css = getComputedStyle(document.documentElement);
const COLOR_BAR = css.getPropertyValue("--chart-bar").trim();
const COLOR_GRID = css.getPropertyValue("--chart-grid").trim();
const COLOR_TEXT = css.getPropertyValue("--text-soft").trim();

const SOURCE_NAMES = { kev: "KEV", cveorg: "CVE.org", euvd: "EUVD" };

/** "kev,cveorg,euvd" -> "KEV + CVE.org + EUVD" */
export function sourcesLabel(sources) {
  return (sources ?? "").split(",").filter(Boolean).map((s) => SOURCE_NAMES[s] ?? s).join(" + ");
}

/** Opciones comunes: ejes discretos, sin leyenda, barras con esquinas redondeadas. */
function baseOptions(horizontal) {
  const valueAxis = {
    beginAtZero: true,
    grid: { color: COLOR_GRID },
    border: { display: false },
    ticks: { color: COLOR_TEXT, precision: 0 },
  };
  const categoryAxis = {
    grid: { display: false },
    border: { color: COLOR_GRID },
    ticks: { color: COLOR_TEXT },
  };
  return {
    indexAxis: horizontal ? "y" : "x",       // "y" = barras horizontales
    responsive: true,
    maintainAspectRatio: false,               // la altura la decide el CSS (.chart-box)
    plugins: {
      legend: { display: false },
      tooltip: { displayColors: false },
    },
    scales: horizontal ? { x: valueAxis, y: categoryAxis } : { x: categoryAxis, y: valueAxis },
  };
}

function draw(id, labels, values, horizontal) {
  charts[id]?.destroy();                      // si ya existía, la quitamos primero
  const canvas = document.getElementById(id);
  charts[id] = new Chart(canvas, {
    type: "bar",
    data: {
      labels,
      datasets: [{
        data: values,
        backgroundColor: COLOR_BAR,
        borderRadius: 4,
        maxBarThickness: horizontal ? 22 : 18,
      }],
    },
    options: baseOptions(horizontal),
  });
}

export function renderSources(rows) {
  draw("chart-sources", rows.map((r) => sourcesLabel(r.sources)), rows.map((r) => r.count), true);
}

export function renderMonths(rows) {
  // "2026-03" -> "mar 26"
  const fmt = new Intl.DateTimeFormat("es-ES", { month: "short", year: "2-digit" });
  const labels = rows.map((r) => fmt.format(new Date(`${r.month}-01T00:00:00`)));
  draw("chart-months", labels, rows.map((r) => r.count), false);
}

export function renderVendors(rows) {
  draw("chart-vendors", rows.map((r) => r.vendor), rows.map((r) => r.count), true);
}
