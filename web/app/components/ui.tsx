"use client";

import { useEffect, useState, type ReactNode } from "react";

/** A plain titled block inside a tab. */
export function Section({ title, right, children }: { title: ReactNode; right?: ReactNode; children: ReactNode }) {
  return (
    <section className="section">
      <div className="section-head">
        <h2>{title}</h2>
        {right && <div className="section-right">{right}</div>}
      </div>
      {children}
    </section>
  );
}

/** Two-column key/value table. Rows with an undefined value are skipped. */
export function KV({ rows }: { rows: [ReactNode, ReactNode | undefined][] }) {
  return (
    <div className="table-scroll">
      <table className="kv">
        <tbody>
          {rows.filter(([, v]) => v !== undefined).map(([k, v], i) => (
            <tr key={i}>
              <th>{k}</th>
              <td>{v}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Spinner() {
  return <span className="spinner" role="status" aria-label="running" />;
}

/** ✓ / ✗ / pending marker: the only colored element in tables. */
export function Verdict({ ok, yes = "✓", no = "✗", pending }: { ok: boolean | null | undefined; yes?: ReactNode; no?: ReactNode; pending?: ReactNode }) {
  if (ok == null) return <span className="muted">{pending ?? "–"}</span>;
  return <span className={ok ? "ok-text" : "bad-text"}>{ok ? yes : no}</span>;
}

export function CopyButton({ text, label = "copy" }: { text: string; label?: string }) {
  const [done, setDone] = useState(false);
  return (
    <button
      className="btn-link"
      onClick={() => {
        navigator.clipboard?.writeText(text).then(
          () => {
            setDone(true);
            setTimeout(() => setDone(false), 1200);
          },
          () => {},
        );
      }}
    >
      {done ? "copied" : label}
    </button>
  );
}

/** Re-render every `ms` while `active` (live elapsed timers). */
export function useTicker(active: boolean, ms = 500) {
  const [, setT] = useState(0);
  useEffect(() => {
    if (!active) return;
    const id = setInterval(() => setT((t) => t + 1), ms);
    return () => clearInterval(id);
  }, [active, ms]);
}
