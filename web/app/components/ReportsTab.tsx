"use client";

import { useState, type ReactNode } from "react";
import { download, reportFileName, reportHtml, reportJson, withoutPrivate, type Report } from "../lib/report";
import type { AppState } from "../lib/types";
import { reportXlsx } from "../lib/xlsx";
import { AttacksTable } from "./AttacksTable";
import { Section } from "./ui";

export function ReportsTab({ st, report, compare, deviceNotes, setDeviceNotes, includePrivate, setIncludePrivate, onSave, history }: {
  st: AppState;
  report: Report | null;
  compare: Report[];
  deviceNotes: string;
  setDeviceNotes: (s: string) => void;
  includePrivate: boolean;
  setIncludePrivate: (v: boolean) => void;
  onSave: () => void;
  history: ReactNode;
}) {
  const [err, setErr] = useState("");
  const safe = (fn: () => void) => () => {
    setErr("");
    try {
      fn();
    } catch (e) {
      console.error(e);
      setErr(String(e));
    }
  };
  const r = report && (includePrivate ? report : withoutPrivate(report));
  const cmp = compare.map((c) => (includePrivate ? c : withoutPrivate(c)));
  return (
    <>
      <Section title="Test report">
        <label className="block">
          Device notes (optional, typed by you; nothing is detected automatically)
          <textarea
            className="input"
            rows={3}
            placeholder="e.g. laptop model, CPU, RAM, browser version, power mode"
            value={deviceNotes}
            onChange={(e) => setDeviceNotes(e.target.value)}
          />
        </label>
        <label className="check">
          <input type="checkbox" checked={includePrivate} onChange={(e) => setIncludePrivate(e.target.checked)} /> include device notes and server info in
          downloads
        </label>
        {!r ? (
          <p className="muted">Create an election (tab 1) to get a report.</p>
        ) : (
          <>
            <p>
              Outcome: <b className={r.outcome === "passed" ? "ok-text" : r.outcome === "failed" ? "bad-text" : ""}>{r.outcome}</b>
              <span className="muted">
                {" "}· contains setup, every ballot, benchmark, aggregation stages and result, receipts, all attack results and the full console log
                {compare.length > 1 && ` · plus a comparison of the ${compare.length} runs selected below`}
              </span>
            </p>
            {r.errors.length > 0 && (
              <ul className="bad-text small">
                {r.errors.slice(0, 5).map((x, i) => <li key={i}>{x}</li>)}
                {r.errors.length > 5 && <li>… {r.errors.length - 5} more</li>}
              </ul>
            )}
            <div className="controls">
              <button className="btn primary" onClick={safe(() => download(reportFileName(r, "html"), reportHtml(r, cmp), "text/html"))}>Download HTML</button>
              <button className="btn" onClick={safe(() => download(reportFileName(r, "xlsx"), reportXlsx(r, cmp) as BlobPart, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"))}>
                Download Excel (.xlsx)
              </button>
              <button className="btn" onClick={safe(() => download(reportFileName(r, "json"), reportJson(r), "application/json"))}>Download JSON</button>
              <button className="btn" onClick={onSave} title="Runs are also saved automatically after aggregation">Save to history now</button>
            </div>
            <p className="muted small">For a PDF, open the HTML report and use Print → Save as PDF.</p>
          </>
        )}
        {err && <p className="bad-text">{err}</p>}
      </Section>

      <Section title="All attacks">
        <AttacksTable rows={st.attacks} showStage />
      </Section>

      {history}
    </>
  );
}
