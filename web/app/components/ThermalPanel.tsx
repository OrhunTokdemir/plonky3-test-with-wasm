"use client";

import { useEffect, useRef, useState } from "react";
import { clock } from "../lib/format";
import { foldSeries, layout, type RefLine, type ThermalSeries } from "../lib/thermalChart";
import type { JobState, ThermalReading } from "../lib/types";

/** The last 10 minutes of readings, kept while the page is open (also across tab switches). */
const WINDOW_MS = 10 * 60_000;
const POLL_MS = 1000;
const RETRY_MS = 5000;
const history: Extract<ThermalReading, { ok: true }>[] = [];

/**
 * Console → Temperature: the server's CPU package and per-core temperatures, live (polls
 * /api/thermal once a second, only while this tab is shown). For watching the temperature by hand;
 * it never changes the job.
 */
export function ThermalPanel({ job }: { job?: JobState }) {
  const [, setTick] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const [table, setTable] = useState(false);
  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout>;
    const poll = async () => {
      let wait = POLL_MS;
      try {
        const res = await fetch("/api/thermal", { cache: "no-store" });
        const r = (await res.json()) as ThermalReading;
        if (r.ok) {
          history.push(r);
          while (history.length && history[0].at < r.at - WINDOW_MS) history.shift();
          setError(null);
        } else {
          setError(`temperature not available: ${r.text}`);
          wait = RETRY_MS;
        }
      } catch (e) {
        setError(`could not ask the server for the temperature (${e instanceof Error ? e.message : String(e)}); retrying`);
        wait = RETRY_MS;
      }
      if (stop) return;
      setTick((t) => t + 1);
      timer = setTimeout(poll, wait);
    };
    void poll();
    return () => {
      stop = true;
      clearTimeout(timer);
    };
  }, []);

  const last = history[history.length - 1];
  const coreLabels = last ? last.cores.map((c) => c.label) : [];
  const raw: ThermalSeries[] = [
    { label: last ? `Package (${last.sensor})` : "Package", values: history.map((h) => h.pkg) },
    ...coreLabels.map((label) => ({ label, values: history.map((h) => h.cores.find((c) => c.label === label)?.c ?? null) })),
  ];
  const series = foldSeries(raw);
  const crit = last?.critC ?? null;
  const refs: RefLine[] = [];
  if (job?.cpu?.thermalGuard && typeof job.cpu.lowerC === "number") {
    refs.push({ c: job.cpu.lowerC, label: `guard target ${job.cpu.lowerC} °C` }, { c: job.cpu.upperC, label: `guard stop ${job.cpu.upperC} °C` });
  }
  if (crit) refs.push({ c: crit, label: `critical ${crit} °C` });
  const hottest = history.length ? Math.max(...history.map((h) => Math.max(h.pkg, ...h.cores.map((c) => c.c)))) : null;

  return (
    <div className="thermal">
      <div className="thermal-head">
        {last ? (
          <span>
            <b>CPU {Math.round(last.pkg)} °C</b> now · hottest {hottest != null ? Math.round(hottest) : "–"} °C in the last {Math.max(1, Math.round((last.at - history[0].at) / 60_000))} min
          </span>
        ) : (
          !error && <span className="muted">reading…</span>
        )}
        {job && job.status === "running" && (
          <span className="muted">
            {" · "}job {job.jobId.slice(0, 8)}:{" "}
            {job.cpu?.thermalGuard ? (job.paused ? "⏸ stopped at the upper limit" : `running ${Math.round((job.duty ?? 1) * 100)}% (thermal guard)`) : "full speed (thermal guard off)"}
          </span>
        )}
        <span className="spacer" />
        <button className="btn small" onClick={() => setTable((t) => !t)} aria-pressed={table}>
          {table ? "Chart" : "Table"}
        </button>
      </div>
      {error && (
        <p className="warn-text small">
          ⚠ {error}. Watch it with a system tool instead (e.g. <code>watch sensors</code> on Linux, LibreHardwareMonitor on Windows).
        </p>
      )}
      {history.length > 1 && (table ? <ThermalTable series={series} /> : <Chart times={history.map((h) => h.at)} series={series} refs={refs} />)}
      <p className="muted small">
        Watching it yourself is the reliable protection: if it stays near the critical temperature, use fewer groups at once, turn turbo off /
        power-saver, or stop the job. Only shown while this tab is open; nothing here changes the job.
      </p>
    </div>
  );
}

function Chart({ times, series, refs }: { times: number[]; series: ThermalSeries[]; refs: RefLine[] }) {
  const wrap = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(720);
  const [hover, setHover] = useState<number | null>(null);
  useEffect(() => {
    const el = wrap.current;
    if (!el) return;
    const ro = new ResizeObserver(() => setWidth(Math.max(320, el.clientWidth)));
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const height = 200;
  const L = layout(times, series, refs, width, height);
  const onMove = (e: React.PointerEvent<SVGRectElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    const px = L.plot.x0 + ((e.clientX - box.left) / box.width) * (L.plot.x1 - L.plot.x0);
    let best = 0;
    for (let i = 1; i < times.length; i++) if (Math.abs(L.x(i) - px) < Math.abs(L.x(best) - px)) best = i;
    setHover(best);
  };
  const hx = hover != null ? L.x(hover) : 0;
  return (
    <div className="thermal-chart" ref={wrap}>
      <svg width={width} height={height} role="img" aria-label="CPU temperatures over the last minutes, °C">
        {L.yTicks.map((t) => (
          <g key={t.c}>
            <line x1={L.plot.x0} x2={L.plot.x1} y1={t.y} y2={t.y} className="grid" />
            <text x={L.plot.x0 - 6} y={t.y + 4} textAnchor="end" className="axis">{t.c}</text>
          </g>
        ))}
        {L.xTicks.map((t) => (
          <text key={t.label} x={t.x} y={height - 6} textAnchor="middle" className="axis">{t.label}</text>
        ))}
        {L.refs.map((r) => (
          <g key={r.label}>
            <line x1={L.plot.x0} x2={L.plot.x1} y1={r.y} y2={r.y} className="ref" />
            <text x={L.plot.x1} y={r.y - 4} textAnchor="end" className="axis">{r.label}</text>
          </g>
        ))}
        {/* Cores first, the package last: on top when they overlap. */}
        {L.paths.map((p, i) => ({ p, i })).reverse().map(({ p, i }) => (
          <path key={p.label} d={p.d} fill="none" stroke={`var(--t-${i + 1})`} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        ))}
        {hover != null && (
          <g>
            <line x1={hx} x2={hx} y1={L.plot.y0} y2={L.plot.y1} className="crosshair" />
            {series.map((s, i) => {
              const v = s.values[hover];
              return v == null ? null : <circle key={s.label} cx={hx} cy={L.y(v)} r={4} fill={`var(--t-${i + 1})`} stroke="var(--bg)" strokeWidth={2} />;
            })}
          </g>
        )}
        <rect
          x={L.plot.x0} y={L.plot.y0} width={L.plot.x1 - L.plot.x0} height={L.plot.y1 - L.plot.y0} fill="transparent"
          onPointerMove={onMove} onPointerLeave={() => setHover(null)}
        />
      </svg>
      {hover != null && (
        <div className="thermal-tip" style={{ left: Math.min(hx + 12, width - 200) }}>
          <div className="muted">{clock(times[hover]).slice(0, 8)}</div>
          {series.map((s, i) => (
            <div key={s.label}>
              <span className="swatch" style={{ background: `var(--t-${i + 1})` }} /> {s.label}: <b>{s.values[hover] != null ? `${s.values[hover]!.toFixed(0)} °C` : "–"}</b>
            </div>
          ))}
        </div>
      )}
      <div className="thermal-legend">
        {L.paths.map((p, i) => (
          <span key={p.label}>
            <span className="swatch" style={{ background: `var(--t-${i + 1})` }} /> {p.label} <b>{p.last != null ? `${Math.round(p.last)} °C` : "–"}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

/** The same readings as a table (accessibility, and the light theme's low-contrast lines): newest 10. */
function ThermalTable({ series }: { series: ThermalSeries[] }) {
  const n = history.length;
  const rows = Array.from({ length: Math.min(10, n) }, (_, k) => n - 1 - k);
  return (
    <table className="thermal-table">
      <thead>
        <tr>
          <th>Time</th>
          {series.map((s) => <th key={s.label}>{s.label}</th>)}
        </tr>
      </thead>
      <tbody>
        {rows.map((i) => (
          <tr key={history[i].at}>
            <td className="mono">{clock(history[i].at).slice(0, 8)}</td>
            {series.map((s) => <td key={s.label}>{s.values[i] != null ? `${s.values[i]!.toFixed(0)} °C` : "–"}</td>)}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
