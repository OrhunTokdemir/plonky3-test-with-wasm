"use client";

import { useState } from "react";
import { GROUP_RAM_GB, MAX_GROUP_DEPTH, aggPlan, fmtEstimate, proveSeconds } from "../lib/estimates";
import { BENCH_BALLOTS, DEPTH_COMPARE } from "../lib/stages";
import { fmtBytes, fmtMs } from "../lib/format";
import { simdLabel, type BenchRow, type SweepRow } from "../lib/types";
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

export function Benchmarks({ bench, sweep, busy, cores, range, onWorkers, onDepths, onSweep }: {
  bench: BenchRow[];
  sweep: SweepRow[];
  busy: boolean;
  cores: number;
  range: { min: number; max: number; recommended: number };
  onWorkers: (workers: number, depth: number) => void;
  onDepths: (workers: number, depths: number[]) => void;
  onSweep: (depths: number[], workers: number) => void;
}) {
  const [bDepth, setBDepth] = useState(3);
  const [bWorkers, setBWorkers] = useState(Math.min(cores, 8));
  const [depths, setDepths] = useState<number[]>([1, 2, 3]);
  const all = Array.from({ length: range.max - range.min + 1 }, (_, i) => range.min + i);
  const groupDepths = all.filter((d) => d <= MAX_GROUP_DEPTH);
  const workers = Math.min(cores, 8);
  const sweepSec = depths.reduce((s, d) => s + 2 + proveSeconds(2 ** d, workers) + aggPlan(2 ** d).seconds, 0);
  const maxRam = Math.max(0, ...depths.map((d) => GROUP_RAM_GB[d] ?? 0));
  const bBallots = Math.min(2 ** bDepth, BENCH_BALLOTS);
  const benchSec = proveSeconds(bBallots, 1) + proveSeconds(bBallots, bWorkers) + 4;
  const option = (d: number) => (
    <option key={d} value={d}>
      {d} ({(2 ** d).toLocaleString("en")} voters)
    </option>
  );
  const compareDepths = DEPTH_COMPARE.filter((d) => d >= range.min && d <= range.max);
  const compareSec = compareDepths.reduce((s, d) => s + proveSeconds(Math.min(2 ** d, BENCH_BALLOTS), 1) + proveSeconds(Math.min(2 ** d, BENCH_BALLOTS), bWorkers) + (d >= 14 ? 20 : 4), 0);
  const seq = (depth?: number) => bench.find((x) => x.depth === depth && x.label === "sequential");

  return (
    <>
      <section className="section">
        <h2>Browser proving: 1 worker vs several</h2>
        <Explainer where="Your browser, in throwaway elections (your Run-test election is not touched)" time={fmtEstimate(benchSec)}>
          Proves up to {BENCH_BALLOTS} ballots of a throwaway election twice: once on a single Web Worker, once on several in parallel. Shows how much
          your CPU&apos;s cores speed up ballot proving. Run it at several tree depths to see that proving hardly depends on the depth (the proof
          trace is always 256 rows); rows of other depths are kept for comparison.
        </Explainer>
        <div className="controls">
          <label>
            Tree depth{" "}
            <select value={bDepth} onChange={(e) => setBDepth(Number(e.target.value))} disabled={busy}>
              <optgroup label={`Recommended (${range.min}–${range.recommended})`}>{all.filter((d) => d <= range.recommended).map(option)}</optgroup>
              {range.max > range.recommended && <optgroup label={`Experimental (${range.recommended + 1}–${range.max})`}>{all.filter((d) => d > range.recommended).map(option)}</optgroup>}
            </select>{" "}
            <span className="muted">({bBallots} ballots)</span>
          </label>
          <label>
            Parallel workers{" "}
            <input type="number" min={2} max={cores} value={bWorkers} onChange={(e) => setBWorkers(Math.max(2, Math.min(cores, Number(e.target.value) || 2)))} disabled={busy} />{" "}
            <span className="muted">(your browser reports {cores} cores)</span>
          </label>
          <button className="btn primary" disabled={busy} onClick={() => onWorkers(bWorkers, bDepth)}>
            Run comparison
          </button>
          <button className="btn" disabled={busy} onClick={() => onDepths(bWorkers, compareDepths)} title="The same comparison at several tree depths, one after another">
            Compare depths {compareDepths.join(", ")} ({fmtEstimate(compareSec)})
          </button>
        </div>
        {bench.length > 0 && (
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th className="num">depth</th>
                  <th className="num">setup</th>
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
                  <tr key={`${r.depth}-${r.label}`}>
                    <td className="num">{r.depth ?? "–"}</td>
                    <td className="num">{r.setupMs != null ? fmtMs(r.setupMs) : "–"}</td>
                    <td>{r.label === "sequential" ? "1 worker" : "parallel"}</td>
                    <td className="num">{r.workers}</td>
                    <td className="num">{r.ballots}</td>
                    <td className="num">{fmtMs(r.wallMs)}</td>
                    <td className="num">{r.proofsPerSec.toFixed(2)}</td>
                    <td className="num">{fmtMs(r.proveAvgMs)}</td>
                    <td className="num">{fmtMs(r.verifyAvgMs)}</td>
                    <td className="num">{seq(r.depth) ? `${(seq(r.depth)!.wallMs / r.wallMs).toFixed(2)}×` : "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="section">
        <h2>Group-size sweep: how one group proof scales</h2>
        <Explainer
          where="Browser for the ballots, server for each aggregation; one depth after another"
          time={`${fmtEstimate(sweepSec)} for the selected depths, up to ${maxRam} GB of server memory`}
        >
          For each selected size 2^d, creates an election of 2^d voters who all vote, proves their ballots and builds one group proof of 2^d slots. The
          table and charts show how time, proof size and server memory of a single group grow with its size; that decides how large the groups of a
          big election can be under a memory budget. Receipts are skipped. Cancel keeps the rows that are already finished.
        </Explainer>
        <div className="controls">
          {groupDepths.map((d) => (
            <label key={d} className="check">
              <input type="checkbox" checked={depths.includes(d)} disabled={busy} onChange={(e) => setDepths((cur) => (e.target.checked ? [...cur, d].sort() : cur.filter((x) => x !== d)))} />
              {2 ** d} ballots ({fmtEstimate(aggPlan(2 ** d).seconds)}, {GROUP_RAM_GB[d]} GB)
            </label>
          ))}
        </div>
        {(sweepSec > 600 || maxRam > 8) && (
          <p className="warn-text">This selection takes {fmtEstimate(sweepSec)} and needs up to {maxRam} GB of server memory. Make sure the server has enough free RAM.</p>
        )}
        <div className="actions">
          <button className="btn primary" disabled={busy || !depths.length} onClick={() => onSweep(depths, workers)}>
            Run sweep ({depths.length} size{depths.length === 1 ? "" : "s"}, {fmtEstimate(sweepSec)})
          </button>
        </div>
        {sweep.length > 0 && (
          <>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">group size</th>
                    <th>build</th>
                    <th className="num">proving (browser)</th>
                    <th className="num">aggregate</th>
                    <th className="num">derive key</th>
                    <th className="num">verify</th>
                    <th className="num">whole job</th>
                    <th className="num">proof size</th>
                    <th className="num">peak RAM</th>
                    <th className="num">RAM: prove</th>
                    <th className="num">RAM: derive key</th>
                    <th className="num">RAM: verify</th>
                    <th>verified</th>
                  </tr>
                </thead>
                <tbody>
                  {sweep.map((r) => (
                    <tr key={r.depth}>
                      <td className="num">{r.voters}</td>
                      <td>{r.simd ? simdLabel(r.simd) : "–"}</td>
                      <td className="num">{fmtMs(r.proveWallMs)}</td>
                      <td className="num">{fmtMs(r.aggregateMs)}</td>
                      <td className="num">{fmtMs(r.deriveMs)}</td>
                      <td className="num">{fmtMs(r.verifyMs)}</td>
                      <td className="num">{fmtMs(r.jobMs)}</td>
                      <td className="num">{fmtBytes(r.proofBytes)}</td>
                      <td className="num">{r.peakRssKb ? fmtBytes(r.peakRssKb * 1024) : "–"}</td>
                      <td className="num">{kb(r.ram?.proveKb)}</td>
                      <td className="num">{kb(r.ram?.deriveKb)}</td>
                      <td className="num">{kb(r.ram?.verifyKb)}</td>
                      <td>{r.verify === "Ok(())" ? <Status kind="pass">yes ✓</Status> : <Status kind="fail">{r.verify}</Status>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="chart-pair">
              <BarChart title="Group proof time by group size" unit="s" rows={sweep.map((r) => ({ label: `${r.voters} voters`, value: r.aggregateMs / 1000 }))} fmt={(v) => v.toFixed(v < 10 ? 1 : 0)} />
              <BarChart
                title="Server peak memory by group size"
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

const kb = (x?: number) => (x ? fmtBytes(x * 1024) : "–");
