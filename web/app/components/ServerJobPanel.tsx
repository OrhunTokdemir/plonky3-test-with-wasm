"use client";

import { useEffect, useState } from "react";
import { clock, fmtMs } from "../lib/format";
import { fmtEstimate } from "../lib/estimates";
import { CPU_LIMITS, cpuError, simdLabel, type CpuSettings, type JobState } from "../lib/types";
import { useConfirm } from "./ConfirmDialog";
import { CopyButton, Spinner, useTicker } from "./ui";

/** Matches every build's aggregator: target/release, target/<cpu>/release and a package's bin/. */
const BIN_PATTERN = "'/(release|bin)/aggregator'";
const OPEN_KEY = "voter-stark-jobbar-open";

/**
 * One line in the header while a server aggregation job runs: status, a Stop (kill) button and a
 * "Job details" toggle. The details (time limit, keep running, Linux kill commands with the
 * process id) fold out below the line; closed by default, the choice is remembered.
 */
export type CpuChange = Partial<Pick<CpuSettings, "thermalGuard" | "lowerC" | "upperC" | "lowPriority">>;

export function ServerJobBar({ job, label, keepAlive, onStop, onExtend, onNoLimit, onKeepAlive, onCpuChange }: {
  job: JobState;
  /** What the page is doing, e.g. "building the aggregate proof". */
  label: string | null;
  keepAlive: boolean;
  onStop: () => Promise<string>;
  onExtend: (minutes: number) => void;
  onNoLimit: () => void;
  onKeepAlive: (on: boolean) => void;
  /** Change the running job's thermal guard, its limits or its priority; resolves to the server's note, if any. */
  onCpuChange: (change: CpuChange) => Promise<string | undefined>;
}) {
  useTicker(true, 1000);
  const [open, setOpen] = useState(false);
  const [stopping, setStopping] = useState<string | null>(null);
  const [confirmEl, ask] = useConfirm();
  useEffect(() => {
    try {
      setOpen(localStorage.getItem(OPEN_KEY) === "1");
    } catch {
      // Storage blocked: stays closed.
    }
  }, []);
  const toggle = () =>
    setOpen((o) => {
      try {
        localStorage.setItem(OPEN_KEY, o ? "0" : "1");
      } catch {
        // Not remembered.
      }
      return !o;
    });

  const now = Date.now();
  const elapsed = job.startedAt ? now - job.startedAt : 0;
  const paused = job.paused ?? null;
  // While paused the server holds the deadline still and moves it on resume.
  const left = job.deadlineAt ? Math.max(0, job.deadlineAt - (paused ? paused.since : now)) : null;
  const nearLimit = !!job.limitMs && left !== null && left < job.limitMs * 0.2;
  // Expected run time for its ballots and build, plus what the thermal guard stopped it (not the time limit).
  const expected = job.expectedMs ? job.expectedMs + (job.stoppedMs ?? 0) : null;
  const progress = jobProgress(job.stages ?? []);
  const pid = job.pid;
  const commands: [string, string][] = pid
    ? [
        [`kill ${pid}`, "ask the aggregator to stop"],
        [`kill -9 ${pid}`, "force it, if it still runs after a few seconds"],
        [`ps -p ${pid} -o pid,etime,rss,cmd`, "check: no process listed = it is gone"],
      ]
    : [];
  const stray: [string, string][] = [
    [`pgrep -af ${BIN_PATTERN}`, "list every aggregator process"],
    [`pkill -f ${BIN_PATTERN}`, "kill all of them"],
  ];

  return (
    <div className="job-bar-wrap" data-job-id={job.jobId} data-pid={pid}>
      <div className="job-bar busy" role="status">
        <span className="job-bar-text">
          <Spinner /> {label ? <span className="job-bar-label">Running: {label} · </span> : null}server job <span className="mono">{job.jobId.slice(0, 8)}</span>
          {" · "}
          {job.status === "queued" ? (
            "queued"
          ) : (
            <>
              pid <b className="mono">{pid ?? "–"}</b>
              {job.build && <> · <b>{simdLabel(job.build.simd)}</b></>} · {fmtMs(elapsed)} elapsed
              {expected !== null && (elapsed > expected
                ? <span className="muted"> · taking longer than expected ({fmtEstimate(expected / 1000)})</span>
                : <> · expected {fmtEstimate(expected / 1000)}</>)}
              {progress && <> · {progress}</>}
            </>
          )}
          {job.status === "running" && <CpuText job={job} now={now} />}
          {nearLimit && !paused && <span className="warn-text"> · ⚠ time limit: stops in {fmtMs(left ?? 0)}</span>}
          {stopping && <span className="warn-text"> · {stopping}</span>}
        </span>
        <span className="spacer" />
        {paused && (
          <button className="btn small" title="Switch the thermal guard off for this job: the aggregator runs at full speed again" onClick={() => void onCpuChange({ thermalGuard: false })}>
            ▶ Resume now
          </button>
        )}
        <button
          className="btn danger small"
          disabled={stopping !== null}
          title="Kill the aggregator process on the server"
          onClick={async () => {
            // Not window.confirm: it blocks the page, so the job's status polls stop and the
            // server would kill the job after 60 s while the question is still open.
            const ok = await ask({
              title: "Stop the server aggregation?",
              body: `This kills the aggregator${pid ? ` (process ${pid})` : ""}. Groups that are already proven are kept: "Restart, reusing finished groups" continues from them.`,
              confirm: "Stop it",
              cancel: "Keep running",
            });
            if (!ok) return;
            setStopping("stopping…");
            onStop().then(setStopping, (e) => setStopping(`could not stop: ${e}`));
          }}
        >
          ■ Stop
        </button>
        <button className="btn small" onClick={toggle} aria-expanded={open}>
          {open ? "▾" : "▸"} Job details
        </button>
      </div>

      {open && (
        <div className="job-details">
          <div className="job-details-row">
            <b>Time limit</b>
            <span className={nearLimit ? "warn-text" : ""}>
              {job.limitMs === null || job.deadlineAt === null
                ? "none: it runs until it finishes or you stop it"
                : job.deadlineAt
                  ? <>a safety stop, not the expected time: stops it at {clock(job.deadlineAt).slice(0, 8)} if it still runs ({fmtMs(left ?? 0)} from now, {fmtMs(job.limitMs!)} in all){nearLimit && " · a slow computer may need more time"}</>
                  : <>a safety stop, not the expected time: {fmtMs(job.limitMs ?? 0)} once it starts</>}
            </span>
            <button className="btn small" onClick={() => onExtend(10)}>+10 min</button>
            <button className="btn small" onClick={onNoLimit} disabled={job.limitMs === null}>No limit</button>
          </div>
          {job.cpu && typeof job.cpu.lowerC === "number" && <LiveCpuControls job={job} cpu={job.cpu} onCpuChange={onCpuChange} />}
          <div className="job-details-row">
            <label className="check">
              <input type="checkbox" checked={keepAlive} onChange={(e) => onKeepAlive(e.target.checked)} /> keep running if I close this page
            </label>
            <span className="muted small">
              {keepAlive ? "Load it later by job id; stop it here or with the commands below." : "Otherwise closing the page stops it (after a browser crash: within 60 s)."}
            </span>
          </div>
          <div>
            <b>Kill it from a Linux terminal</b> <span className="muted small">(if the Stop button does not work)</span>
            {pid ? <Commands rows={commands} /> : <p className="muted small">The process id appears once the job leaves the queue.</p>}
            <details className="small">
              <summary>Stray aggregator processes (e.g. from an old server)</summary>
              <Commands rows={stray} />
            </details>
          </div>
        </div>
      )}
      {confirmEl}
    </div>
  );
}

function Commands({ rows }: { rows: [string, string][] }) {
  return (
    <div className="codeblock">
      {rows.map(([cmd, note]) => (
        <div key={cmd} className="cmd-row">
          <code>{cmd}</code>
          <span className="muted small"># {note}</span>
          <CopyButton text={cmd} />
        </div>
      ))}
    </div>
  );
}

/**
 * Where the aggregator is, from its stage lines: "5/32 groups done" (proven or taken from a checkpoint; from the
 * plan line on, so "0/1 groups done" while the only group is proven), "merging (level 2)", "verifying", "saving";
 * null before the plan line.
 */
export function jobProgress(stages: { name: string }[]): string | null {
  let done = 0;
  let of = 0;
  let tail: string | null = null;
  for (const { name } of stages) {
    const plan = /^aggregating \d+ ballots.*?: (\d+) group\(s\)/.exec(name);
    if (plan) {
      of = Number(plan[1]);
      continue;
    }
    const g = /^group (\d+)\/(\d+) (proven|taken)/.exec(name);
    if (g) {
      done++;
      of = Number(g[2]);
      tail = null;
      continue;
    }
    const m = /^merge level (\d+)/.exec(name);
    if (m) tail = `merging (level ${m[1]})`;
    else if (/^(deriving|verifying)/.test(name)) tail = "verifying";
    else if (/^trying forged/.test(name)) tail = "trying forged aggregates";
    else if (/^saving/.test(name)) tail = "saving";
  }
  if (tail) return tail;
  return of ? `${done}/${of} group${of === 1 ? "" : "s"} done` : null;
}

/** " · CPU 84 °C · running 70% (target 85 °C)", " · CPU – (no reading)", " · ⏸ Stopped: CPU at the 95 °C upper limit". */
function CpuText({ job, now }: { job: JobState; now: number }) {
  const cpu = job.cpu;
  const guard = !!cpu?.thermalGuard && typeof cpu.lowerC === "number";
  if (job.paused && cpu) {
    return (
      <span className="warn-text">
        {" · "}⏸ Stopped: CPU {Math.round(job.cpuTempC ?? job.paused.tempC)} °C, at the {cpu.upperC} °C upper limit; runs again at {cpu.lowerC} °C ({fmtMs(now - job.paused.since)}, time limit paused)
      </span>
    );
  }
  if (job.cpuTempC == null) {
    return (
      <span className={guard ? "warn-text" : "muted"} title={job.thermalNote ?? undefined}>
        {" · "}CPU – (no reading{guard ? ": thermal guard inactive" : ""})
      </span>
    );
  }
  const duty = job.duty ?? 1;
  return (
    <span className="muted">
      {" · "}CPU {Math.round(job.cpuTempC)} °C
      {guard && <span className={duty < 1 ? "warn-text" : ""}> · running {Math.round(duty * 100)}% (target {cpu!.lowerC} °C)</span>}
    </span>
  );
}

/** Thermal guard on/off, its two limits and the priority of a running job (PATCH, applied within a second). */
function LiveCpuControls({ job, cpu, onCpuChange }: { job: JobState; cpu: CpuSettings; onCpuChange: (c: CpuChange) => Promise<string | undefined> }) {
  const [lower, setLower] = useState(String(cpu.lowerC));
  const [upper, setUpper] = useState(String(cpu.upperC));
  const [note, setNote] = useState<string | null>(null);
  // Follow the server's values when they change elsewhere (another tab, the Setup step).
  useEffect(() => setLower(String(cpu.lowerC)), [cpu.lowerC]);
  useEffect(() => setUpper(String(cpu.upperC)), [cpu.upperC]);
  const send = (c: CpuChange) => onCpuChange(c).then((n) => setNote(n ?? null), (e) => setNote(String(e)));
  const apply = () => {
    const next = { ...cpu, lowerC: Number(lower), upperC: Number(upper) };
    const err = cpuError(next);
    if (err) return setNote(err);
    if (next.lowerC !== cpu.lowerC || next.upperC !== cpu.upperC) void send({ lowerC: next.lowerC, upperC: next.upperC });
  };
  const onKey = (e: React.KeyboardEvent) => e.key === "Enter" && apply();
  const { lowerMin, lowerMax, upperMax, gap } = CPU_LIMITS;
  return (
    <div className="job-details-row cpu-live">
      <label className="check">
        <input type="checkbox" checked={cpu.thermalGuard} onChange={(e) => void send({ thermalGuard: e.target.checked })} /> Thermal guard <span className="muted">(experimental)</span>
      </label>
      <label>
        lower limit (holds the CPU here){" "}
        <input type="number" className="num-input" min={lowerMin} max={lowerMax} value={lower} onChange={(e) => setLower(e.target.value)} onBlur={apply} onKeyDown={onKey} /> °C
      </label>
      <label>
        upper limit (full stop){" "}
        <input type="number" className="num-input" min={Number(lower) + gap} max={upperMax} value={upper} onChange={(e) => setUpper(e.target.value)} onBlur={apply} onKeyDown={onKey} /> °C
      </label>
      <label className="check" title="The operating system lets a normal user lower a process's priority, but not raise it again">
        <input type="checkbox" checked={cpu.lowPriority} disabled={cpu.lowPriority} onChange={(e) => void send({ lowPriority: e.target.checked })} /> low priority
        {cpu.lowPriority && <span className="muted small"> (cannot be switched off while it runs)</span>}
      </label>
      <span className="muted small">
        {job.cpuSensor ? `sensor ${job.cpuSensor}` : job.thermalNote ? `no reading: ${job.thermalNote}` : "no reading yet"}
        {job.cpuTempAvgC != null && ` · 15 s average ${Math.round(job.cpuTempAvgC)} °C`}
        {job.stoppedMs ? ` · stopped ${fmtMs(job.stoppedMs)} so far` : ""}
        {job.hardStops ? ` · upper limit hit ${job.hardStops}×` : ""}
      </span>
      {note && <span className="warn-text small">{note}</span>}
    </div>
  );
}
