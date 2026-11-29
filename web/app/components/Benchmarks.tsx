"use client";

import { useState } from "react";
import { AGG_RAM_GB, AGG_SECONDS, fmtEstimate, proveSeconds } from "../lib/estimates";
import { fmtBytes, fmtMs } from "../lib/format";
import type { BenchRow, SweepRow } from "../lib/types";
import { Explainer, Status } from "./Explainer";

/** One horizontal single-series bar chart (title names the measure; values at the bar tips). */
function BarChart({ title, rows, unit, fmt }: { title: string; rows: { label: string; value: number }[]; unit: string; fmt: (v: number) => string }) {
  if (!rows.length) return null;
  const W = 520;
  const left = 78;
  const right = 90;
  const bar = 20;
  const gap = 12;
  const h = rows.length * (bar + gap) + 8;
  const max = Math.max(...rows.map((r) => r.value), 1e-9);
  return (
    <figure className="chart">
      <figcaption>{title}</figcaption>
      <svg viewBox={`0 0 ${W} ${h}`} width="100%" role="img" aria-label={`${title}: ${rows.map((r) => `${r.label} ${fmt(r.value)}`).join(", ")}`}>
        <line x1={left} x2={left} y1={0} y2={h - 4} className="chart-axis" />
        {rows.map((r, i) => {
          const y = i * (bar + gap) + 4;
          const w = Math.max(4, ((W - left - right) * r.value) / max);
          const rr = Math.min(4, w);
          // Square at the baseline, 4 px rounded data-end.
          const d = `M${left},${y} h${w - rr} a${rr},${rr} 0 0 1 ${rr},${rr} v${bar - 2 * rr} a${rr},${rr} 0 0 1 -${rr},${rr} h-${w - rr} z`;
          return (
            <g key={r.label} className="chart-row">
              <title>{`${r.label}: ${fmt(r.value)} ${unit}`}</title>
              <rect x={0} y={y - gap / 2} width={W} height={bar + gap} fill="transparent" />
              <text x={left - 8} y={y + bar / 2} dominantBaseline="middle" textAnchor="end" className="chart-label">{r.label}</text>
              <path d={d} className="chart-bar" />
              <text x={left + w + 6} y={y + bar / 2} dominantBaseline="middle" className="chart-value">{fmt(r.value)} {unit}</text>
            </g>
          );
        })}
      </svg>
    </figure>
  );
}

export function Benchmarks({ bench, sweep, busy, cores, range, onWorkers, onSweep }: {
  bench: BenchRow[];
  sweep: SweepRow[];
  busy: boolean;
  cores: number;
  range: { min: number; max: number };
  onWorkers: (workers: number, depth: number) => void;
  onSweep: (depths: number[], workers: number) => void;
}) {
  const [bDepth, setBDepth] = useState(3);
  const [bWorkers, setBWorkers] = useState(Math.min(cores, 8));
  const [depths, setDepths] = useState<number[]>([1, 2, 3]);
  const all = Array.from({ length: range.max - range.min + 1 }, (_, i) => range.min + i);
  const workers = Math.min(cores, 8);
  const sweepSec = depths.reduce((s, d) => s + 2 + proveSeconds(d, workers) + (AGG_SECONDS[d] ?? 400), 0);
  const maxRam = Math.max(0, ...depths.map((d) => AGG_RAM_GB[d] ?? 0));
  const benchSec = proveSeconds(bDepth, 1) + proveSeconds(bDepth, bWorkers) + 4;

  return (
    <>
      <section className="section">
        <h2>Browser proving: 1 worker vs several</h2>
        <Explainer where="Your browser, in throwaway elections (your Run-test election is not touched)" time={fmtEstimate(benchSec)}>
          Proves every ballot of a small election twice: once on a single Web Worker, once on several in parallel. Shows how much your CPU&apos;s cores
          speed up ballot proving.
        </Explainer>
        <div className="controls">
          <label>
            Voters{" "}
            <select value={bDepth} onChange={(e) => setBDepth(Number(e.target.value))} disabled={busy}>
              {all.map((d) => (
                <option key={d} value={d}>{2 ** d}</option>
              ))}
            </select>
          </label>
          <label>
            Parallel workers{" "}
            <input type="number" min={2} max={cores} value={bWorkers} onChange={(e) => setBWorkers(Math.max(2, Math.min(cores, Number(e.target.value) || 2)))} disabled={busy} />{" "}
            <span className="muted">(your browser reports {cores} cores)</span>
          </label>
          <button className="btn primary" disabled={busy} onClick={() => onWorkers(bWorkers, bDepth)}>
            Run comparison
          </button>
        </div>
        {bench.length > 0 && (
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th>run</th>
                  <th className="num">workers</th>
                  <th className="num">ballots</th>
                  <th className="num">total time</th>
                  <th className="num">proofs per second</th>
                  <th className="num">avg prove</th>
                  <th className="num">avg verify</th>
                  <th className="num">speed-up</th>
                </tr>
              </thead>
              <tbody>
                {bench.map((r) => (
                  <tr key={r.label}>
                    <td>{r.label === "sequential" ? "1 worker" : "parallel"}</td>
                    <td className="num">{r.workers}</td>
                    <td className="num">{r.ballots}</td>
                    <td className="num">{fmtMs(r.wallMs)}</td>
                    <td className="num">{r.proofsPerSec.toFixed(2)}</td>
                    <td className="num">{fmtMs(r.proveAvgMs)}</td>
                    <td className="num">{fmtMs(r.verifyAvgMs)}</td>
                    <td className="num">{(bench[0].wallMs / r.wallMs).toFixed(2)}×</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="section">
        <h2>Depth sweep: how aggregation scales</h2>
        <Explainer
          where="Browser for the ballots, server for each aggregation; one depth after another"
          time={`${fmtEstimate(sweepSec)} for the selected depths, up to ${maxRam} GB of server memory`}
        >
          For each selected tree depth, creates a new election, proves all its ballots and builds the aggregate proof. The table and charts show how
          time, proof size and server memory grow with the number of voters. Receipts are skipped. Cancel keeps the rows that are already finished.
        </Explainer>
        <div className="controls">
          {all.map((d) => (
            <label key={d} className="check">
              <input type="checkbox" checked={depths.includes(d)} disabled={busy} onChange={(e) => setDepths((cur) => (e.target.checked ? [...cur, d].sort() : cur.filter((x) => x !== d)))} />
              depth {d} ({2 ** d} voters, {fmtEstimate(AGG_SECONDS[d])}, {AGG_RAM_GB[d]} GB)
            </label>
          ))}
        </div>
        {(sweepSec > 600 || maxRam > 8) && (
          <p className="warn-text">This selection takes {fmtEstimate(sweepSec)} and needs up to {maxRam} GB of server memory. Make sure the server has enough free RAM.</p>
        )}
        <div className="actions">
          <button className="btn primary" disabled={busy || !depths.length} onClick={() => onSweep(depths, workers)}>
            Run sweep ({depths.length} depth{depths.length === 1 ? "" : "s"}, {fmtEstimate(sweepSec)})
          </button>
        </div>
        {sweep.length > 0 && (
          <>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">depth</th>
                    <th className="num">voters</th>
                    <th className="num">proving (browser)</th>
                    <th className="num">aggregate</th>
                    <th className="num">derive key</th>
                    <th className="num">verify</th>
                    <th className="num">whole job</th>
                    <th className="num">proof size</th>
                    <th className="num">peak RAM</th>
                    <th>verified</th>
                  </tr>
                </thead>
                <tbody>
                  {sweep.map((r) => (
                    <tr key={r.depth}>
                      <td className="num">{r.depth}</td>
                      <td className="num">{r.voters}</td>
                      <td className="num">{fmtMs(r.proveWallMs)}</td>
                      <td className="num">{fmtMs(r.aggregateMs)}</td>
                      <td className="num">{fmtMs(r.deriveMs)}</td>
                      <td className="num">{fmtMs(r.verifyMs)}</td>
                      <td className="num">{fmtMs(r.jobMs)}</td>
                      <td className="num">{fmtBytes(r.proofBytes)}</td>
                      <td className="num">{r.peakRssKb ? fmtBytes(r.peakRssKb * 1024) : "–"}</td>
                      <td>{r.verify === "Ok(())" ? <Status kind="pass">yes ✓</Status> : <Status kind="fail">{r.verify}</Status>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="chart-pair">
              <BarChart title="Aggregation time by number of voters" unit="s" rows={sweep.map((r) => ({ label: `${r.voters} voters`, value: r.aggregateMs / 1000 }))} fmt={(v) => v.toFixed(v < 10 ? 1 : 0)} />
              <BarChart
                title="Server peak memory by number of voters"
                unit="GiB"
                rows={sweep.filter((r) => r.peakRssKb).map((r) => ({ label: `${r.voters} voters`, value: r.peakRssKb! / 1024 / 1024 }))}
                fmt={(v) => v.toFixed(2)}
              />
            </div>
          </>
        )}
      </section>
    </>
  );
}
