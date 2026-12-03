"use client";

import { DEFAULT_BUDGET_GB, MAX_TURNOUT, RUN_PRESETS, aggPlan, fmtEstimate, planText, runSeconds } from "../../lib/estimates";
import { fmtMs, hexDigest } from "../../lib/format";
import { CPU_LIMITS, DEFAULT_CPU, cpuProfile, cpuSummary, type AppState, type CpuSettings } from "../../lib/types";
import { Explainer } from "../Explainer";
import { Term } from "../Term";
import { CopyButton, KV } from "../ui";

export type DepthRange = { min: number; max: number; recommended: number };
export type AggSettings = { budgetGb: number; merge: boolean; cpu: CpuSettings };
/** The server's CPU temperature sensor, from /api/info. */
export type ThermalInfo = { sensor: string | null; tempC: number | null; windows: boolean };

/** Voter-list leaves shown in the table (a depth-16 list has 65 536). */
const LEAVES_SHOWN = 64;

export function SetupStep({ st, depth, setDepth, turnout, setTurnout, agg, setAgg, range, workers, cores, serverFreeGb, thermal, onCreate, onRunAll, busy }: {
  st: AppState;
  depth: number;
  setDepth: (d: number) => void;
  turnout: number;
  setTurnout: (n: number) => void;
  agg: AggSettings;
  setAgg: (a: AggSettings) => void;
  range: DepthRange;
  workers: number;
  cores: number;
  /** Free memory on the server when the page loaded (GB), if known. */
  serverFreeGb?: number;
  thermal?: ThermalInfo;
  onCreate: () => void;
  onRunAll: () => void;
  busy: boolean;
}) {
  const e = st.election;
  const depths = Array.from({ length: range.max - range.min + 1 }, (_, i) => range.min + i);
  const maxTurnout = Math.min(2 ** depth, MAX_TURNOUT);
  const plan = aggPlan(turnout, agg.budgetGb, cores, agg.merge);
  const experimental = depth > range.recommended;
  const total = runSeconds(turnout, workers, agg.budgetGb);
  const option = (d: number) => (
    <option key={d} value={d}>
      {d} ({(2 ** d).toLocaleString("en")} registered voters)
    </option>
  );
  return (
    <>
      <Explainer
        proves={<>Nobody can later swap or extend the voter list: every ballot is checked against this <Term k="signedRoot">signed root</Term>.</>}
        where="Your browser (WebAssembly)"
        time={depth >= 14 ? "A few seconds" : "Under a second"}
      >
        The registrar registers {(2 ** depth).toLocaleString("en")} voters. Each voter gets a secret, and the hash of that secret becomes one{" "}
        <Term k="leaf">leaf</Term> of the <Term k="voterList">voter list</Term>. The whole list is summarized by one{" "}
        <Term k="root">Merkle root</Term>, which the registrar signs together with the election id and the{" "}
        <Term k="depth">tree depth</Term>. Then {turnout.toLocaleString("en")} of them vote.
      </Explainer>

      <h3>Choose a size</h3>
      <div className="preset-grid" role="radiogroup" aria-label="Election size">
        {RUN_PRESETS.filter((p) => p.depth >= range.min && p.depth <= range.max).map((p) => {
          const on = depth === p.depth && turnout === p.turnout;
          const pp = aggPlan(p.turnout, agg.budgetGb, cores, agg.merge);
          return (
            <button key={p.id} role="radio" aria-checked={on} className={`preset ${on ? "on" : ""}`} disabled={busy} onClick={() => (setDepth(p.depth), setTurnout(p.turnout))}>
              <span className="preset-title">{p.label}</span>
              <span>
                {p.turnout.toLocaleString("en")} of {(2 ** p.depth).toLocaleString("en")} voters · depth {p.depth}
              </span>
              <span className="muted small">
                {fmtEstimate(runSeconds(p.turnout, workers, agg.budgetGb))} total · {pp.ramGb.toFixed(1)} GB server RAM
              </span>
              <span className="muted small">{p.note}</span>
            </button>
          );
        })}
      </div>
      <details className="advanced" open={experimental || undefined}>
        <summary>Advanced: tree depth, turnout, server memory, CPU protection</summary>
        <div className="controls">
          <label>
            Tree depth{" "}
            <select value={depth} onChange={(x) => setDepth(Number(x.target.value))} disabled={busy}>
              <optgroup label={`Recommended (${range.min}–${range.recommended})`}>{depths.filter((d) => d <= range.recommended).map(option)}</optgroup>
              {range.max > range.recommended && (
                <optgroup label={`Experimental (${range.recommended + 1}–${range.max})`}>{depths.filter((d) => d > range.recommended).map(option)}</optgroup>
              )}
            </select>
          </label>
          <label>
            Voters who vote{" "}
            <input type="number" min={1} max={maxTurnout} value={turnout} disabled={busy} onChange={(x) => setTurnout(Math.max(1, Math.min(maxTurnout, Math.floor(Number(x.target.value)) || 1)))} />{" "}
            <span className="muted">(1–{maxTurnout.toLocaleString("en")}; any number)</span>
          </label>
          <label>
            Server memory budget{" "}
            <input type="number" min={2} max={256} step={1} value={agg.budgetGb} disabled={busy} onChange={(x) => setAgg({ ...agg, budgetGb: Math.max(2, Math.min(256, Number(x.target.value) || DEFAULT_BUDGET_GB)) })} /> GB
          </label>
          <label className="check">
            <input type="checkbox" checked={agg.merge} disabled={busy} onChange={(x) => setAgg({ ...agg, merge: x.target.checked })} /> merge the group proofs into one
          </label>
        </div>
        <p className="muted small">
          Ballots are sorted by nullifier and split into groups of at most 32; each group gets its own proof, then the group proofs are merged pairwise
          into one. The budget decides the group size and how many groups are proven at once (default {DEFAULT_BUDGET_GB} GB for a 32 GB machine).
        </p>
        <CpuProtection cpu={agg.cpu} setCpu={(cpu) => setAgg({ ...agg, cpu })} thermal={thermal} busy={busy} />
      </details>
      <p className="summary-line">
        Plan: {turnout.toLocaleString("en")} ballots → {planText(plan)} · {fmtEstimate(total)} in total · peak ≈{plan.ramGb.toFixed(1)} GB server memory ·{" "}
        {cpuSummary(agg.cpu)}
      </p>
      {serverFreeGb != null && serverFreeGb < plan.ramGb + 0.5 && (
        <p className="warn-text">
          ⚠ The server has only {serverFreeGb.toFixed(1)} GB of memory free right now (other programs use the rest). The aggregator lowers its
          budget to what is free, so it proves fewer groups at once or uses smaller groups and takes longer. Close other programs for the full
          plan.
        </p>
      )}
      {experimental && (
        <p className="warn-text">
          ⚠ Experimental depth {depth}: {(2 ** depth).toLocaleString("en")} registered voters. Needs high CPU power and a lot of memory; you will be asked to
          confirm.
        </p>
      )}

      <div className="actions">
        <button
          className="btn primary big"
          disabled={busy}
          onClick={() => (!e || confirm("Create a new election? The current ballots, aggregate and receipts are discarded.")) && onCreate()}
        >
          {e ? "Create a new election" : "Create election"} ({(2 ** depth).toLocaleString("en")} voters, {turnout.toLocaleString("en")} vote)
        </button>
        <button className="btn" disabled={busy} onClick={onRunAll} title="Create the election, prove all ballots, build the aggregate and check receipts without stopping">
          Run all 4 steps automatically ({fmtEstimate(total)})
        </button>
      </div>

      {e && (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            Election {e.electionId} created with {e.voters.toLocaleString("en")} registered voters in {fmtMs(e.setupMs)}; {e.participants.length.toLocaleString("en")} of them vote.
          </p>
          <KV
            rows={[
              ["Election id", e.electionId],
              ["Tree depth / voters", `${e.depth} / ${e.voters.toLocaleString("en")}`],
              ["Voters who vote", `${e.participants.length.toLocaleString("en")} (spread over the tree)`],
              ["Merkle root", <span key="r" className="mono wrap">{hexDigest(e.root)} <CopyButton text={hexDigest(e.root)} /></span>],
              ["Signature", `ML-DSA-65 (post-quantum), ${e.rootSignature.length} bytes, over (election id, depth, root)`],
            ]}
          />
          <div className="published">
            <h4>Published by the registrar</h4>
            <KV
              rows={[
                ["Registrar key fingerprint", <span key="f" className="mono wrap">{e.fingerprint.match(/.{1,4}/g)?.join(" ")} <CopyButton text={e.fingerprint} /></span>],
                ["Election id", e.electionId],
              ]}
            />
            <p className="muted small">
              Voters compare these with the official ones (for example on the election website). Each voter&apos;s device receives an{" "}
              <Term k="electionPackage">election package</Term> (root, signature, <Term k="registrarKey">registrar key</Term>, own path) and, before
              proving, checks that the key matches this <Term k="fingerprint">fingerprint</Term>, the signature matches the root, and its own
              registration is in that signed voter list. That is how a voter knows the root really comes from the registrar.
            </p>
          </div>
          <details className="advanced" open={e.voters <= 8}>
            <summary>
              Voter list ({e.voters.toLocaleString("en")} leaves{e.voters > LEAVES_SHOWN ? `, first ${LEAVES_SHOWN} shown` : ""})
            </summary>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">voter</th>
                    <th>leaf = H(secret)</th>
                  </tr>
                </thead>
                <tbody>
                  {Array.from({ length: Math.min(e.voters, LEAVES_SHOWN) }, (_, v) => (
                    <tr key={v}>
                      <td className="num">{v}</td>
                      <td className="mono small">{hexDigest(e.leaves.slice(v * 8, v * 8 + 8))}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </details>
        </>
      )}
    </>
  );
}

/** Advanced → CPU protection: profile, thermal guard, low priority. Applies to every server job (run, security tests, benchmarks). */
function CpuProtection({ cpu, setCpu, thermal, busy }: { cpu: CpuSettings; setCpu: (c: CpuSettings) => void; thermal?: ThermalInfo; busy: boolean }) {
  const profile = cpuProfile(cpu);
  const { pauseMin, pauseMax, resumeMin, gap } = CPU_LIMITS;
  const clampInt = (v: string, lo: number, hi: number, dflt: number) => Math.max(lo, Math.min(hi, Math.round(Number(v)) || dflt));
  const sensor =
    thermal === undefined ? null : thermal.sensor ? (
      <span className="muted small">
        sensor {thermal.sensor}
        {thermal.tempC != null && <>, now {Math.round(thermal.tempC)} °C</>}
      </span>
    ) : (
      <span className="warn-text small">
        ⚠ No CPU temperature sensor on this server: not available
        {thermal.windows && " (install and run LibreHardwareMonitor to enable it)"}.
      </span>
    );
  return (
    <fieldset className="cpu-protection">
      <legend>CPU protection (server aggregation)</legend>
      <div className="controls" role="radiogroup" aria-label="CPU protection profile">
        <label className="check">
          <input type="radio" name="cpu-profile" checked={profile === "protected"} disabled={busy} onChange={() => setCpu({ ...DEFAULT_CPU })} /> Protected (default)
        </label>
        <label className="check">
          <input type="radio" name="cpu-profile" checked={profile === "performance"} disabled={busy} onChange={() => setCpu({ ...cpu, lowPriority: false, thermalGuard: false })} />{" "}
          High performance
        </label>
        <label className="check">
          <input type="radio" name="cpu-profile" checked={profile === "custom"} readOnly disabled /> Custom
        </label>
      </div>
      <div className="controls">
        <label className="check">
          <input type="checkbox" checked={cpu.thermalGuard} disabled={busy} onChange={(x) => setCpu({ ...cpu, thermalGuard: x.target.checked })} /> Pause when the CPU is hot:
        </label>
        <label>
          pause at{" "}
          <input
            type="number" min={pauseMin} max={pauseMax} value={cpu.pauseAtC} disabled={busy || !cpu.thermalGuard}
            onChange={(x) => {
              const pauseAtC = clampInt(x.target.value, pauseMin, pauseMax, DEFAULT_CPU.pauseAtC);
              setCpu({ ...cpu, pauseAtC, resumeAtC: Math.min(cpu.resumeAtC, pauseAtC - gap) });
            }}
          />{" "}
          °C
        </label>
        <label>
          resume at{" "}
          <input
            type="number" min={resumeMin} max={cpu.pauseAtC - gap} value={cpu.resumeAtC} disabled={busy || !cpu.thermalGuard}
            onChange={(x) => setCpu({ ...cpu, resumeAtC: clampInt(x.target.value, resumeMin, cpu.pauseAtC - gap, DEFAULT_CPU.resumeAtC) })}
          />{" "}
          °C
        </label>
        {sensor}
      </div>
      <div className="controls">
        <label className="check">
          <input type="checkbox" checked={cpu.lowPriority} disabled={busy} onChange={(x) => setCpu({ ...cpu, lowPriority: x.target.checked })} /> Low priority
        </label>
        <span className="muted small">the aggregator yields to programs you use (below normal, nice 10)</span>
      </div>
      <p className="muted small">
        A long aggregation keeps CPU cores at 100% for hours. The thermal guard pauses the aggregator while the CPU is at or above the pause
        temperature and resumes it once it has cooled; paused time does not count against the time limit, and heat never cancels a job. High
        performance turns both off. These settings apply to every server job (run, security tests, benchmarks).
      </p>
    </fieldset>
  );
}
