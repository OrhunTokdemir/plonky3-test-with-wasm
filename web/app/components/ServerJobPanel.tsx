"use client";

import { useState } from "react";
import { clock, fmtMs } from "../lib/format";
import type { JobState } from "../lib/types";
import { CopyButton, Spinner, useTicker } from "./ui";

const BIN_PATTERN = "target/release/aggregator";

/**
 * Shown whenever a server aggregation job runs: what it is, a clear Stop (kill) button, the exact
 * Linux commands to kill it by hand (with its process id), its time limit and the keep-alive choice.
 */
export function ServerJobPanel({ job, keepAlive, onStop, onExtend, onNoLimit, onKeepAlive }: {
  job: JobState;
  keepAlive: boolean;
  onStop: () => Promise<string>;
  onExtend: (minutes: number) => void;
  onNoLimit: () => void;
  onKeepAlive: (on: boolean) => void;
}) {
  useTicker(true, 1000);
  const [stopping, setStopping] = useState<string | null>(null);
  const now = Date.now();
  const elapsed = job.startedAt ? now - job.startedAt : 0;
  const left = job.deadlineAt ? job.deadlineAt - now : null;
  const nearLimit = job.limitMs && left !== null && left < job.limitMs * 0.2;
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
    <section className="job-panel" aria-label="Server aggregation job" data-job-id={job.jobId} data-pid={pid}>
      <div className="job-panel-head">
        <div>
          <h2>
            <Spinner /> Server aggregation {job.status === "queued" ? "queued" : "running"}
          </h2>
          <p className="small">
            Job <span className="mono">{job.jobId.slice(0, 8)}</span> <CopyButton text={job.jobId} label="copy id" /> · process id{" "}
            <b className="mono">{pid ?? "– (not started yet)"}</b> · {job.stage} · running for {fmtMs(elapsed)}
          </p>
        </div>
        <span className="spacer" />
        <button
          className="btn danger big"
          disabled={stopping !== null}
          onClick={() => {
            if (!window.confirm(`Stop the server aggregation${pid ? ` (process ${pid})` : ""}? The work done so far is lost.`)) return;
            setStopping("stopping…");
            onStop().then(setStopping, (e) => setStopping(`could not stop: ${e}`));
          }}
        >
          ■ Stop aggregation (kill process)
        </button>
      </div>
      {stopping && <p className="warn-text small">{stopping}</p>}

      <div className="job-panel-grid">
        <div>
          <h4>Time limit</h4>
          <p className={`small ${nearLimit ? "warn-text" : ""}`}>
            {job.limitMs === null || job.deadlineAt === null
              ? "No limit: it runs until it finishes or you stop it."
              : job.deadlineAt
                ? <>Stops automatically at {clock(job.deadlineAt).slice(0, 8)} ({fmtMs(Math.max(0, left!))} left of {fmtMs(job.limitMs!)}).{nearLimit && " A slow computer may need more time: extend it."}</>
                : <>{fmtMs(job.limitMs ?? 0)} once it starts.</>}
          </p>
          <div className="actions tight">
            <button className="btn small" onClick={() => onExtend(10)}>+10 min</button>
            <button className="btn small" onClick={onNoLimit} disabled={job.limitMs === null}>No limit</button>
          </div>
        </div>
        <div>
          <h4>If you close this page</h4>
          <label className="check small">
            <input type="checkbox" checked={keepAlive} onChange={(e) => onKeepAlive(e.target.checked)} /> keep it running (load it later by job id)
          </label>
          <p className="muted small">
            {keepAlive
              ? "It keeps running when this page is closed; stop it here or with the commands below."
              : "Closing or reloading this page stops it. If the browser crashes, the server stops it after 60 s without a status check."}
          </p>
        </div>
      </div>

      <details className="advanced" open>
        <summary>If the button does not work: kill it from a Linux terminal</summary>
        {pid ? <Commands rows={commands} /> : <p className="muted small">The process id appears once the job leaves the queue.</p>}
        <p className="muted small">Find any stray aggregator processes (e.g. from an old server):</p>
        <Commands rows={stray} />
      </details>
    </section>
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
