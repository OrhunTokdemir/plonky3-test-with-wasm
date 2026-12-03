"use client";

import { useEffect, useState } from "react";
import { clock, fmtMs } from "../lib/format";
import type { JobState } from "../lib/types";
import { useConfirm } from "./ConfirmDialog";
import { CopyButton, Spinner, useTicker } from "./ui";

const BIN_PATTERN = "target/release/aggregator";
const OPEN_KEY = "voter-stark-jobbar-open";

/**
 * One line in the header while a server aggregation job runs: status, a Stop (kill) button and a
 * "Job details" toggle. The details (time limit, keep running, Linux kill commands with the
 * process id) fold out below the line; closed by default, the choice is remembered.
 */
export function ServerJobBar({ job, label, keepAlive, onStop, onExtend, onNoLimit, onKeepAlive, onThermalGuard }: {
  job: JobState;
  /** What the page is doing, e.g. "building the aggregate proof". */
  label: string | null;
  keepAlive: boolean;
  onStop: () => Promise<string>;
  onExtend: (minutes: number) => void;
  onNoLimit: () => void;
  onKeepAlive: (on: boolean) => void;
  /** Switch the job's thermal guard; off also resumes a paused job ("Resume now"). */
  onThermalGuard: (on: boolean) => void;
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
          {job.status === "queued" ? "queued" : <>pid <b className="mono">{pid ?? "–"}</b> · {fmtMs(elapsed)}</>}
          {paused ? (
            <span className="warn-text">
              {" · "}⏸ Paused for cooling: CPU {Math.round(job.cpuTempC ?? paused.tempC)} °C, resumes at {job.cpu?.resumeAtC ?? "–"} °C ({fmtMs(now - paused.since)}, time limit paused)
            </span>
          ) : (
            job.cpuTempC != null && <span className="muted"> · CPU {Math.round(job.cpuTempC)} °C</span>
          )}
          {left !== null && !paused && <span className={nearLimit ? "warn-text" : "muted"}> · {fmtMs(left)} left</span>}
          {job.limitMs === null && <span className="muted"> · no time limit</span>}
          {stopping && <span className="warn-text"> · {stopping}</span>}
        </span>
        <span className="spacer" />
        {paused && (
          <button className="btn small" title="Resume the aggregator now and stop guarding the temperature for this job" onClick={() => onThermalGuard(false)}>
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
                  ? <>stops at {clock(job.deadlineAt).slice(0, 8)} ({fmtMs(left ?? 0)} left of {fmtMs(job.limitMs!)}){nearLimit && " · a slow computer may need more time"}</>
                  : <>{fmtMs(job.limitMs ?? 0)} once it starts</>}
            </span>
            <button className="btn small" onClick={() => onExtend(10)}>+10 min</button>
            <button className="btn small" onClick={onNoLimit} disabled={job.limitMs === null}>No limit</button>
          </div>
          {job.cpu && (
            <div className="job-details-row">
              <label className="check">
                <input type="checkbox" checked={job.cpu.thermalGuard} onChange={(e) => onThermalGuard(e.target.checked)} /> Pause when the CPU is hot
              </label>
              <span className="muted small">
                pause at {job.cpu.pauseAtC} °C, resume at {job.cpu.resumeAtC} °C ·{" "}
                {job.cpuSensor ? `sensor ${job.cpuSensor}` : "no temperature sensor on this server"}
                {job.pauses ? ` · paused ${job.pauses}× so far, ${fmtMs(job.pausedMs ?? 0)} in all` : ""} ·{" "}
                {job.cpu.lowPriority ? "low priority" : "normal priority"}
              </span>
            </div>
          )}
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
