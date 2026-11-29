"use client";

import type { VerdictLine } from "../lib/verdict";

export function VerdictCard({ lines, onReports }: { lines: VerdictLine[]; onReports?: () => void }) {
  const decided = lines.filter((l) => l.ok !== null);
  const allOk = decided.length > 0 && decided.every((l) => l.ok);
  const anyBad = decided.some((l) => l.ok === false);
  return (
    <section className={`verdict ${anyBad ? "verdict-bad" : allOk ? "verdict-ok" : ""}`}>
      <h2>{anyBad ? "Something failed" : allOk ? "Everything checked out" : "Summary"}</h2>
      <ul>
        {lines.map((l, i) => (
          <li key={i}>
            <span className={`mark ${l.ok === null ? "mark-idle" : l.ok ? "mark-ok" : "mark-bad"}`} aria-hidden>
              {l.ok === null ? "–" : l.ok ? "✓" : "✗"}
            </span>
            <div>
              <div className="verdict-label">
                {l.label}
                <span className="sr-only">{l.ok === null ? " (not run)" : l.ok ? " (pass)" : " (fail)"}</span>
              </div>
              <div className="muted small">{l.meaning}</div>
            </div>
          </li>
        ))}
      </ul>
      {onReports && (
        <button className="btn" onClick={onReports}>
          Download a report →
        </button>
      )}
    </section>
  );
}
