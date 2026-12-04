"use client";

import { useRef, useState } from "react";
import { fmtMs } from "../lib/format";
import { compareRows, parseReportFile, phaseMetrics, type Report } from "../lib/report";
import { Section } from "./ui";

export function HistoryCard({ history, imported, selected, setSelected, onImport, onRemove, onClear, onLoadJob, busy }: {
  history: Report[];
  imported: Report[];
  selected: string[];
  setSelected: (ids: string[]) => void;
  onImport: (r: Report) => void;
  onRemove: (id: string) => void;
  onClear: () => void;
  onLoadJob: (jobId: string) => void;
  busy: boolean;
}) {
  const fileRef = useRef<HTMLInputElement>(null);
  const [importErr, setImportErr] = useState("");
  const [jobId, setJobId] = useState("");
  const all = [...imported, ...history];
  const chosen = selected.map((id) => all.find((r) => r.id === id)).filter((r): r is Report => !!r);
  const toggle = (id: string) => setSelected(selected.includes(id) ? selected.filter((x) => x !== id) : [...selected, id]);
  const rows = chosen.length > 1 ? compareRows(chosen) : [];

  async function importFiles(files: FileList | null) {
    setImportErr("");
    for (const f of Array.from(files ?? [])) {
      try {
        if (f.size > 20 * 1024 * 1024) throw new Error("file larger than 20 MiB");
        onImport(parseReportFile(await f.text(), f.name));
      } catch (e) {
        setImportErr(`${f.name}: ${e instanceof Error ? e.message : String(e)}`);
      }
    }
    if (fileRef.current) fileRef.current.value = "";
  }

  return (
    <Section title="History and comparison" right={<span className="muted">{history.length} saved · {imported.length} imported</span>}>
      <div className="controls">
        <button className="btn" onClick={() => fileRef.current?.click()}>Import report (.json / .html)</button>
        <input ref={fileRef} type="file" accept=".json,.html,application/json,text/html" multiple hidden onChange={(e) => importFiles(e.target.files)} />
        {history.length > 0 && (
          <button className="btn subtle" onClick={() => confirm("Delete all saved runs from this browser?") && onClear()}>
            Clear history
          </button>
        )}
                <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (jobId.trim()) onLoadJob(jobId.trim());
          }}
        >
          <input className="input mono" placeholder="server job id" value={jobId} onChange={(e) => setJobId(e.target.value)} disabled={busy} size={22} />
          <button className="btn" disabled={busy || !jobId.trim()}>Load job</button>
        </form>
      </div>
      {importErr && <p className="bad-text">{importErr}</p>}
      {all.length === 0 ? (
        <p className="muted">Finished runs are saved here automatically (in this browser only, last 20). Select two or more to compare.</p>
      ) : (
        <div className="table-scroll">
          <table className="grid">
            <thead>
              <tr><th /><th>date</th><th>source</th><th>depth</th><th>voters</th><th>proving wall</th><th>median prove</th><th>attacks</th><th>aggregate</th><th>peak RAM</th><th>outcome</th><th /></tr>
            </thead>
            <tbody>
              {all.map((r) => {
                const par = r.phases.find((p) => p.name === "Parallel" || p.name === "Ballots");
                return (
                  <tr key={`${r.source}-${r.id}`} className={selected.includes(r.id) ? "sel" : ""}>
                    <td><input type="checkbox" checked={selected.includes(r.id)} onChange={() => toggle(r.id)} aria-label="select for comparison" /></td>
                    <td>{r.createdAt.replace("T", " ").slice(0, 16)}</td>
                    <td title={r.fileName}>{r.source === "imported" ? "imported" : r.kind === "loaded" ? "loaded job" : "this browser"}</td>
                    <td>{r.settings.depth}</td>
                    <td>{r.settings.voters}</td>
                    <td>{fmtMs(par?.wallMs)}</td>
                    <td>{par ? fmtMs(phaseMetrics(par).prove?.median) : "–"}</td>
                    <td>{r.attacks?.length ? `${r.attacks.filter((a) => a.rejected).length}/${r.attacks.length} rejected` : "–"}</td>
                    <td>{fmtMs(r.aggregation?.aggregateMs)}</td>
                    <td>{r.aggregation?.peakRssKb ? `${(r.aggregation.peakRssKb / 1024 / 1024).toFixed(2)} GiB` : "–"}</td>
                    <td className={r.outcome === "passed" ? "ok-text" : r.outcome === "failed" ? "bad-text" : ""}>{r.outcome}</td>
                    <td><button className="btn-link" onClick={() => onRemove(r.id)} title="remove">✕</button></td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {rows.length > 0 && (
        <>
          <h3>Comparison ({chosen.length} runs)</h3>
          <div className="table-scroll">
            <table className="grid compare">
              <thead>
                <tr><th>metric</th>{chosen.map((r, i) => <th key={r.id}>#{i + 1}</th>)}</tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.metric}>
                    <th>{row.metric}</th>
                    {row.values.map((v, i) => <td key={i}>{v ?? "–"}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </Section>
  );
}
