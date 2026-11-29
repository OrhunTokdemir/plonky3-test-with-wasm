"use client";

import { fmtEstimate, proveSeconds } from "../../lib/estimates";
import { fmtMs, stats } from "../../lib/format";
import type { AppState } from "../../lib/types";
import { Explainer, Status } from "../Explainer";
import { Term } from "../Term";
import { Spinner } from "../ui";

export function BallotsStep({ st, workers, setWorkers, maxWorkers, pattern, setPattern, onProve, busy }: {
  st: AppState;
  workers: number;
  setWorkers: (n: number) => void;
  maxWorkers: number;
  pattern: string;
  setPattern: (p: string) => void;
  onProve: () => void;
  busy: boolean;
}) {
  const e = st.election!;
  const b = st.ballots;
  const rows = Object.values(b.rows).sort((x, y) => x.voter - y.voter);
  const accepted = rows.filter((r) => r.result === "Ok(())").length;
  const remaining = e.voters - accepted;
  const prove = stats(rows.map((r) => r.proveMs));
  const verify = stats(rows.map((r) => r.verifyMs));
  const kib = stats(rows.map((r) => r.kib));
  return (
    <>
      <Explainer
        proves={<>Each accepted voter is on the list and votes only once, yet nobody learns which voter cast which ballot (the <Term k="nullifier">nullifier</Term> is unlinkable to the voter).</>}
        where={`Your browser: ${workers} Web Worker${workers === 1 ? "" : "s"} prove in parallel, a separate worker acts as the ballot box`}
        time={fmtEstimate(proveSeconds(e.depth, workers))}
      >
        Every voter creates a <Term k="ballotProof">ballot proof</Term>: &quot;my leaf is in the signed voter list&quot;, plus a{" "}
        <Term k="nullifier">nullifier</Term> and their vote, without revealing which leaf is theirs. The{" "}
        <Term k="ballotBox">ballot box</Term> verifies each proof and refuses anyone who already voted.
      </Explainer>

      <div className="actions">
        <button className="btn primary big" disabled={busy || remaining === 0} onClick={onProve}>
          {remaining === 0 ? "All ballots accepted ✓" : accepted === 0 ? `Prove and submit ${e.voters} ballots` : `Prove the remaining ${remaining} ballots`}
        </button>
      </div>
      <details className="advanced">
        <summary>Advanced: workers and votes</summary>
        <div className="controls">
          <label>
            Browser workers{" "}
            <input type="number" min={1} max={maxWorkers} value={workers} onChange={(x) => setWorkers(Math.max(1, Math.min(maxWorkers, Number(x.target.value) || 1)))} disabled={busy} />{" "}
            <span className="muted">(1–{maxWorkers}; more workers = faster, if your CPU has the cores)</span>
          </label>
          <label>
            Votes{" "}
            <select value={pattern} onChange={(x) => setPattern(x.target.value)} disabled={busy}>
              <option value="roundrobin">spread evenly (voter mod 3)</option>
              <option value="zero">everyone votes candidate 0</option>
              <option value="random">random</option>
            </select>
          </label>
        </div>
      </details>

      {rows.length > 0 || b.proving.length > 0 ? (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            <b>{accepted} of {e.voters}</b> ballots accepted
            {b.wallMs != null && rows.length > 0 && <> in {fmtMs(b.wallMs)} ({((rows.length / b.wallMs) * 1000).toFixed(2)} proofs per second on {b.workers} worker{b.workers === 1 ? "" : "s"})</>}.
            {b.tally.length > 0 && <> Tally so far: {b.tally.map((n, c) => `candidate ${c}: ${n}`).join(", ")}.</>}
          </p>
          {prove && (
            <p className="muted">
              Proving took {fmtMs(prove.avg)} on average (fastest {fmtMs(prove.min)}, slowest {fmtMs(prove.max)}); verifying {fmtMs(verify?.avg)}; each proof is {kib?.avg.toFixed(1)} KiB.
            </p>
          )}
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th className="num">voter</th>
                  <th className="num">vote</th>
                  <th className="num">worker</th>
                  <th className="num">prove time</th>
                  <th className="num">verify time</th>
                  <th className="num">proof size</th>
                  <th>ballot box</th>
                </tr>
              </thead>
              <tbody>
                {Array.from({ length: e.voters }, (_, i) => {
                  const r = b.rows[i];
                  if (!r)
                    return (
                      <tr key={i}>
                        <td className="num">{i}</td>
                        <td colSpan={6} className="muted">{b.proving.includes(i) ? <><Spinner /> proving…</> : "waiting"}</td>
                      </tr>
                    );
                  return (
                    <tr key={i}>
                      <td className="num">{r.voter}</td>
                      <td className="num">{r.vote}</td>
                      <td className="num">{r.worker}</td>
                      <td className="num">{fmtMs(r.proveMs)}</td>
                      <td className="num">{fmtMs(r.verifyMs)}</td>
                      <td className="num">{r.kib.toFixed(1)} KiB</td>
                      <td>{r.result === "Ok(())" ? <Status kind="pass">accepted ✓</Status> : <Status kind="fail">{r.result}</Status>}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      ) : null}
    </>
  );
}
