"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { clock } from "../lib/format";
import type { LogLine, Stage } from "../lib/types";

const FILTERS: { id: "all" | Stage; label: string }[] = [
  { id: "all", label: "All" },
  { id: "setup", label: "Setup" },
  { id: "ballots", label: "Ballots" },
  { id: "aggregation", label: "Aggregation" },
  { id: "server", label: "Server" },
  { id: "receipts", label: "Receipts" },
  { id: "attacks", label: "Security tests" },
];

/** The one console of the page: every stage logs here. Docked at the bottom of every tab. */
export function ConsolePanel({ lines, onClear }: { lines: LogLine[]; onClear: () => void }) {
  // Collapsed by default; opens by itself when a new error is logged.
  const [open, setOpen] = useState(false);
  const errors = lines.filter((l) => l.level === "error").length;
  const seenErrors = useRef(0);
  useEffect(() => {
    if (errors > seenErrors.current) setOpen(true);
    seenErrors.current = errors;
  }, [errors]);
  const [stage, setStage] = useState<"all" | Stage>("all");
  const [problemsOnly, setProblemsOnly] = useState(false);
  const [tall, setTall] = useState(false);
  const shown = useMemo(
    () => lines.filter((l) => (stage === "all" || l.stage === stage || (stage === "aggregation" && l.stage === "server")) && (!problemsOnly || l.level !== "info")),
    [lines, lines.length, stage, problemsOnly], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const problems = lines.filter((l) => l.level !== "info").length;
  const ref = useRef<HTMLDivElement>(null);
  const stick = useRef(true);
  useEffect(() => {
    const el = ref.current;
    if (el && stick.current) el.scrollTop = el.scrollHeight;
  }, [shown.length, open]);
  const text = () => shown.map((l) => `${clock(l.at)}  ${l.stage.padEnd(11)} ${l.level === "info" ? "" : l.level.toUpperCase() + " "}${l.text}`).join("\n");

  return (
    <div className={`console ${open ? "" : "closed"} ${tall ? "tall" : ""}`}>
      <div className="console-bar">
        <button className="btn-link strong" onClick={() => setOpen((o) => !o)} aria-expanded={open}>
          {open ? "▾" : "▸"} Console (technical log)
        </button>
        <span className="muted small">{lines.length} lines</span>
        {errors > 0 && <span className="badge-error">{errors} error{errors === 1 ? "" : "s"}</span>}
        {problems - errors > 0 && <span className="muted small">{problems - errors} warning{problems - errors === 1 ? "" : "s"}</span>}
        {open && (
          <>
            <span className="spacer" />
            <label>
              stage{" "}
              <select value={stage} onChange={(e) => setStage(e.target.value as typeof stage)}>
                {FILTERS.map((f) => (
                  <option key={f.id} value={f.id}>{f.label}</option>
                ))}
              </select>
            </label>
            <label className="check">
              <input type="checkbox" checked={problemsOnly} onChange={(e) => setProblemsOnly(e.target.checked)} /> warnings/errors only
            </label>
            <button className="btn small" onClick={() => navigator.clipboard?.writeText(text()).catch(() => {})}>Copy</button>
            <button className="btn small" onClick={onClear}>Clear</button>
            <button className="btn small" onClick={() => setTall((t) => !t)}>{tall ? "Smaller" : "Larger"}</button>
          </>
        )}
      </div>
      {open && (
        <div
          className="console-body"
          ref={ref}
          onScroll={(e) => {
            const el = e.currentTarget;
            stick.current = el.scrollHeight - el.scrollTop - el.clientHeight < 24;
          }}
        >
          {shown.length === 0 && <div className="muted">No output yet.</div>}
          {shown.map((l, i) => (
            <div key={i} className={`line l-${l.level}`}>
              <span className="ts">{clock(l.at)}</span>
              <span className="stage">{l.stage}</span>
              <span className="msg">{l.text}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
