"use client";

import type { ReactNode } from "react";

/** The "what happens" box at the top of every step and test group. */
export function Explainer({ children, proves, where, time }: { children: ReactNode; proves?: ReactNode; where?: ReactNode; time?: ReactNode }) {
  return (
    <div className="explainer">
      <div className="explainer-label">What happens</div>
      <div>{children}</div>
      {(proves || where || time) && (
        <dl className="explainer-facts">
          {proves && (
            <div>
              <dt>What this proves</dt>
              <dd>{proves}</dd>
            </div>
          )}
          {where && (
            <div>
              <dt>Where it runs</dt>
              <dd>{where}</dd>
            </div>
          )}
          {time && (
            <div>
              <dt>Expected time</dt>
              <dd>{time}</dd>
            </div>
          )}
        </dl>
      )}
    </div>
  );
}

/** PASS / FAIL style status: always a word plus an icon, never color alone. */
export function Status({ kind, children }: { kind: "pass" | "fail" | "error" | "na" | "running" | "idle"; children?: ReactNode }) {
  const text = { pass: "PASS ✓", fail: "FAIL ✗", error: "ERROR", na: "N/A –", running: "running…", idle: "not run" }[kind];
  return <span className={`status status-${kind}`}>{children ?? text}</span>;
}
