"use client";

import { DEFAULT_BUDGET_GB, MAX_TURNOUT, RUN_PRESETS, aggPlan, aggregatorBuildForEstimates, fmtEstimate, planText, runSeconds } from "../../lib/estimates";
import { fmtMs, hexDigest } from "../../lib/format";
import { CPU_LIMITS, CPU_PROFILES, DEFAULT_CPU, cpuProfile, cpuSummary, simdLabel, type AppState, type CpuProfile, type CpuSettings } from "../../lib/types";
import { Explainer } from "../Explainer";
import { Term } from "../Term";
import { CopyButton, KV } from "../ui";

export type DepthRange = { min: number; max: number; recommended: number };
/** `parallel`: groups proven at once (null: as many as the memory budget allows). */
export type AggSettings = { budgetGb: number; merge: boolean; cpu: CpuSettings; parallel: number | null };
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
  const plan = aggPlan(turnout, agg.budgetGb, cores, agg.merge, agg.parallel);
  const experimental = depth > range.recommended;
  const total = runSeconds(turnout, workers, agg.budgetGb, agg.parallel);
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
          const pp = aggPlan(p.turnout, agg.budgetGb, cores, agg.merge, agg.parallel);
          return (
            <button key={p.id} role="radio" aria-checked={on} className={`preset ${on ? "on" : ""}`} disabled={busy} onClick={() => (setDepth(p.depth), setTurnout(p.turnout))}>
              <span className="preset-title">{p.label}</span>
              <span>
                {p.turnout.toLocaleString("en")} of {(2 ** p.depth).toLocaleString("en")} voters · depth {p.depth}
              </span>
              <span className="muted small">
                {fmtEstimate(runSeconds(p.turnout, workers, agg.budgetGb, agg.parallel))} total · {pp.ramGb.toFixed(1)} GB server RAM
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
        <CpuProtection
          cpu={agg.cpu} setCpu={(cpu) => setAgg({ ...agg, cpu })}
          parallel={agg.parallel} setParallel={(parallel) => setAgg({ ...agg, parallel })}
          mostAtOnce={aggPlan(turnout, agg.budgetGb, cores, agg.merge).parallel} groups={plan.groups}
          thermal={thermal} busy={busy}
        />
      </details>
      <p className="summary-line">
        Plan: {turnout.toLocaleString("en")} ballots → {planText(plan)} · {fmtEstimate(total)} in total
        {aggregatorBuildForEstimates() && ` (${simdLabel(aggregatorBuildForEstimates())} build)`} · peak ≈{plan.ramGb.toFixed(1)} GB server memory ·{" "}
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

/**
 * Advanced → CPU: profile, groups at once, low priority, the experimental thermal guard. Applies to
 * every server job (run, security tests, benchmarks). The CPU settings stay editable while a job
 * runs: the page sends the change to the running job too (low priority can only be switched on).
 */
function CpuProtection({ cpu, setCpu, parallel, setParallel, mostAtOnce, groups, thermal, busy }: {
  cpu: CpuSettings; setCpu: (c: CpuSettings) => void;
  parallel: number | null; setParallel: (p: number | null) => void; mostAtOnce: number; groups: number;
  thermal?: ThermalInfo; busy: boolean;
}) {
  const profile = cpuProfile(cpu);
  const { lowerMin, lowerMax, upperMax, gap } = CPU_LIMITS;
  const clampInt = (v: string, lo: number, hi: number, dflt: number) => Math.max(lo, Math.min(hi, Math.round(Number(v)) || dflt));
  const sensor =
    thermal === undefined ? null : thermal.sensor ? (
      <span className="muted small">
        sensor {thermal.sensor}
        {thermal.tempC != null && <>, now {Math.round(thermal.tempC)} °C</>} (live chart: Console → Temperature)
      </span>
    ) : (
      <span className="warn-text small">
        ⚠ The CPU temperature cannot be read on this server{thermal.windows && " (install and run LibreHardwareMonitor)"}: the guard would do nothing. You
        are asked before a job starts.
      </span>
    );
  const radio = (id: Exclude<CpuProfile, "custom">, label: string) => (
    <label className="check">
      <input type="radio" name="cpu-profile" checked={profile === id} onChange={() => setCpu({ ...CPU_PROFILES[id] })} /> {label}
    </label>
  );
  return (
    <fieldset className="cpu-protection">
      <legend>CPU (server aggregation)</legend>
      <div className="controls" role="radiogroup" aria-label="CPU profile">
        {radio("normal", "Normal (default)")}
        {radio("cool", "Cool (experimental)")}
        {radio("performance", "High performance")}
        <label className="check">
          <input type="radio" name="cpu-profile" checked={profile === "custom"} readOnly disabled /> Custom
        </label>
      </div>
      <div className="controls">
        <label>
          Groups at once{" "}
          <select value={parallel ?? 0} disabled={busy || groups < 2} onChange={(x) => setParallel(Number(x.target.value) || null)}>
            <option value={0}>Auto ({mostAtOnce})</option>
            {Array.from({ length: mostAtOnce }, (_, i) => i + 1).map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <span className="muted small">
          {groups < 2 ? "one group: nothing to run side by side" : "fewer groups at once = less heat and memory, longer run; cannot change while a job runs"}
        </span>
      </div>
      <div className="controls">
        <label className="check">
          <input type="checkbox" checked={cpu.lowPriority} onChange={(x) => setCpu({ ...cpu, lowPriority: x.target.checked })} /> Low priority
        </label>
        <span className="muted small">the aggregator yields to programs you use (below normal, nice 10); while a job runs it can only be switched on</span>
      </div>
      <div className="controls">
        <label className="check">
          <input type="checkbox" checked={cpu.thermalGuard} onChange={(x) => setCpu({ ...cpu, thermalGuard: x.target.checked })} /> Thermal guard{" "}
          <span className="muted">(experimental)</span>
        </label>
        <label>
          lower limit (holds the CPU here){" "}
          <input
            type="number" className="num-input" min={lowerMin} max={lowerMax} value={cpu.lowerC} disabled={!cpu.thermalGuard}
            onChange={(x) => {
              const lowerC = clampInt(x.target.value, lowerMin, lowerMax, DEFAULT_CPU.lowerC);
              setCpu({ ...cpu, lowerC, upperC: Math.max(cpu.upperC, Math.min(upperMax, lowerC + gap)) });
            }}
          />{" "}
          °C
        </label>
        <label>
          upper limit (full stop){" "}
          <input
            type="number" className="num-input" min={cpu.lowerC + gap} max={upperMax} value={cpu.upperC} disabled={!cpu.thermalGuard}
            onChange={(x) => setCpu({ ...cpu, upperC: clampInt(x.target.value, cpu.lowerC + gap, upperMax, DEFAULT_CPU.upperC) })}
          />{" "}
          °C
        </label>
        {sensor}
      </div>
      {cpu.thermalGuard && (
        <p className="warn-text small">
          ⚠ Experimental. On a hot laptop the guard can slow the job so much that it does not finish in a reasonable time (it may run only part of
          the time). Prefer watching the temperature yourself (Console → Temperature) and, if it stays hot, use fewer groups at once, turn turbo off /
          power-saver, or stop the job.
        </p>
      )}
      <p className="muted small">
        The guard keeps the 15 s average CPU temperature at the lower limit by running the aggregator only part of each second, and stops it completely
        while the CPU is at the upper limit. Stopped time does not count against the time limit; heat never cancels a job; a failed temperature
        reading never stops it (the guard then does nothing). All of this can be changed while a job runs, here or in the header's Job details.
      </p>
      <details className="small">
        <summary>Cooling tips (the app does not change these for you)</summary>
        <ul>
          <li>
            Turbo off (Intel, Linux): <code>echo 1 | sudo tee /sys/devices/system/cpu/intel_pstate/no_turbo</code>; back on with <code>echo 0</code>.
          </li>
          <li>
            Power-saver profile: <code>powerprofilesctl set power-saver</code> (Windows: Settings → Power → Best power efficiency).
          </li>
          <li>Fewer groups at once (above): the biggest single lever after turbo.</li>
          <li>A laptop stand or cooling pad, and a clean fan; on battery, a charge limit keeps the battery cooler.</li>
        </ul>
      </details>
    </fieldset>
  );
}
