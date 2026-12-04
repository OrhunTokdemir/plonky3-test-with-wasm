// CPU temperature line chart, shared by the live panel (components/ThermalPanel.tsx) and the HTML
// report (lib/report.ts). Dependency-free: plain geometry, then either JSX or an SVG string.
// Colors follow the dataviz reference palette, categorical slots in fixed order (package first, then
// the cores), validated light and dark (scripts/validate_palette.js; light needs the relief of
// visible values, which the legend and the table view give).

export type ThermalSeries = { label: string; values: (number | null)[] };
export type RefLine = { c: number; label: string };

/** Categorical slots 1–8, light and dark (CSS variables --t-1.. in globals.css use the same values). */
export const SERIES_LIGHT = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"];
export const SERIES_DARK = ["#338ced", "#e76624", "#00a888", "#d28e05", "#e24d8b", "#0aac23", "#9887ef", "#eb6263"];
/** More series than slots (many-core CPUs): fold into the hottest core instead of inventing hues. */
export const MAX_SERIES = SERIES_LIGHT.length;

export type ChartLayout = {
  width: number; height: number;
  plot: { x0: number; x1: number; y0: number; y1: number };
  yMin: number; yMax: number;
  yTicks: { y: number; c: number }[];
  xTicks: { x: number; label: string }[];
  paths: { label: string; d: string; last: number | null }[];
  refs: { y: number; label: string }[];
  x: (i: number) => number;
  y: (c: number) => number;
};

/**
 * Fold per-core series down to MAX_SERIES lines: package, then cores; past the limit the remaining
 * cores become one "hottest other core" line.
 */
export function foldSeries(series: ThermalSeries[]): ThermalSeries[] {
  if (series.length <= MAX_SERIES) return series;
  const keep = series.slice(0, MAX_SERIES - 1);
  const rest = series.slice(MAX_SERIES - 1);
  const n = rest[0].values.length;
  const values = Array.from({ length: n }, (_, i) => {
    const vs = rest.map((s) => s.values[i]).filter((v): v is number => v != null);
    return vs.length ? Math.max(...vs) : null;
  });
  return [...keep, { label: `hottest of ${rest.length} other cores`, values }];
}

/** Times (ms) and series of the same length; the y range always includes the reference lines. */
export function layout(times: number[], series: ThermalSeries[], refs: RefLine[], width: number, height: number): ChartLayout {
  const plot = { x0: 40, x1: width - 8, y0: 8, y1: height - 22 };
  const all = series.flatMap((s) => s.values.filter((v): v is number => v != null));
  const lo = all.length ? Math.min(...all, ...refs.map((r) => r.c)) : 40;
  const hi = Math.max(...all, ...refs.map((r) => r.c), 50);
  const yMin = Math.max(0, Math.floor((lo - 5) / 10) * 10);
  const yMax = Math.ceil((hi + 2) / 10) * 10;
  const t0 = times[0] ?? 0;
  const t1 = Math.max(times[times.length - 1] ?? 1, t0 + 1);
  const x = (i: number) => plot.x0 + ((times[i] - t0) / (t1 - t0)) * (plot.x1 - plot.x0);
  const y = (c: number) => plot.y1 - ((c - yMin) / (yMax - yMin)) * (plot.y1 - plot.y0);
  const yTicks: ChartLayout["yTicks"] = [];
  const step = yMax - yMin > 50 ? 20 : 10;
  for (let c = yMin; c <= yMax; c += step) yTicks.push({ y: y(c), c });
  const xTicks: ChartLayout["xTicks"] = [];
  const span = t1 - t0;
  const every = span > 2 * 3600_000 ? 1800_000 : span > 3600_000 ? 900_000 : span > 1200_000 ? 300_000 : span > 300_000 ? 120_000 : 60_000;
  for (let t = Math.ceil(t0 / every) * every; t <= t1; t += every) {
    const d = new Date(t);
    xTicks.push({ x: plot.x0 + ((t - t0) / span) * (plot.x1 - plot.x0), label: `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}` });
  }
  const paths = series.map((s) => {
    let d = "";
    let pen = false;
    s.values.forEach((v, i) => {
      if (v == null) {
        pen = false;
        return;
      }
      d += `${pen ? "L" : "M"}${x(i).toFixed(1)},${y(v).toFixed(1)}`;
      pen = true;
    });
    const last = [...s.values].reverse().find((v) => v != null) ?? null;
    return { label: s.label, d, last };
  });
  return { width, height, plot, yMin, yMax, yTicks, xTicks, paths, refs: refs.map((r) => ({ y: y(r.c), label: r.label })), x, y };
}

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]!);

/** Static SVG for the HTML report (light colors, legend below, values in the table next to it). */
export function thermalSvg(times: number[], series: ThermalSeries[], refs: RefLine[], width = 720, height = 220): string {
  const L = layout(times, series, refs, width, height);
  const grid = L.yTicks.map((t) => `<line x1="${L.plot.x0}" x2="${L.plot.x1}" y1="${t.y}" y2="${t.y}" stroke="#e3e3e3"/><text x="${L.plot.x0 - 6}" y="${t.y + 4}" text-anchor="end" font-size="11" fill="#555">${t.c}</text>`).join("");
  const xs = L.xTicks.map((t) => `<text x="${t.x}" y="${height - 6}" text-anchor="middle" font-size="11" fill="#555">${t.label}</text>`).join("");
  const refsSvg = L.refs.map((r) => `<line x1="${L.plot.x0}" x2="${L.plot.x1}" y1="${r.y}" y2="${r.y}" stroke="#555" stroke-dasharray="4 4"/><text x="${L.plot.x1}" y="${r.y - 4}" text-anchor="end" font-size="11" fill="#555">${esc(r.label)}</text>`).join("");
  const lines = L.paths.map((p, i) => ({ p, i })).reverse().map(({ p, i }) => `<path d="${p.d}" fill="none" stroke="${SERIES_LIGHT[i]}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>`).join("");
  const legend = series.map((s, i) => `<span style="margin-right:14px;white-space:nowrap"><span style="display:inline-block;width:14px;height:3px;background:${SERIES_LIGHT[i]};vertical-align:middle;margin-right:5px;border-radius:2px"></span>${esc(s.label)}</span>`).join("");
  return `<figure style="margin:8px 0"><svg viewBox="0 0 ${width} ${height}" width="100%" style="max-width:${width}px" role="img" aria-label="CPU temperature during the aggregation, °C">${grid}${xs}${refsSvg}${lines}</svg><figcaption style="font-size:12.5px;color:#111">${legend} <span style="color:#555">°C</span></figcaption></figure>`;
}
