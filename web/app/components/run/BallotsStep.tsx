"use client";

import { refusalText } from "../../lib/stages";
import { fmtEstimate, proveSeconds } from "../../lib/estimates";
import { provingMetrics } from "../../lib/distribution";
import { fmtMs, stats } from "../../lib/format";
import type { AppState } from "../../lib/types";
import { Explainer, Status } from "../Explainer";
import { Term } from "../Term";
import { Spinner } from "../ui";

/** Above this many voters the ballot table starts folded. */
const TABLE_OPEN_MAX = 64;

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
  const rootOk = rows.filter((r) => r.rootCheck === "Ok(())").length;
  const refused = rows.filter((r) => r.rootCheck && r.rootCheck !== "Ok(())");
  const n = e.participants.length;
  const remaining = n - accepted;
  const prove = stats(rows.map((r) => r.proveMs));
  const verify = stats(rows.map((r) => r.verifyMs));
  const kib = stats(rows.map((r) => r.kib));
  const metrics = provingMetrics(rows, b.wallMs ?? 0, b.workers);
  return (
    <>
      <Explainer
        proves={<>Each accepted voter is on the list and votes only once, yet nobody learns which voter cast which ballot (the <Term k="nullifier">nullifier</Term> is unlinkable to the voter).</>}
        where={`Your browser: ${workers} Web Worker${workers === 1 ? "" : "s"} prove in parallel, a separate worker acts as the ballot box`}
        time={fmtEstimate(proveSeconds(remaining || n, workers))}
      >
        First, each voter&apos;s device checks its <Term k="electionPackage">election package</Term>: the{" "}
        <Term k="registrarKey">registrar key</Term> matches the published <Term k="fingerprint">fingerprint</Term>, the ML-DSA-65 signature matches
        (election id, depth, root), and the voter&apos;s own leaf is in that signed list. Only then does it create a{" "}
        <Term k="ballotProof">ballot proof</Term>: &quot;my leaf is in the signed voter list&quot;, plus a{" "}
        <Term k="nullifier">nullifier</Term> and their vote, without revealing which leaf is theirs. The{" "}
        <Term k="ballotBox">ballot box</Term> verifies each proof and refuses anyone who already voted.
      </Explainer>

      <div className="actions">
        <button className="btn primary big" disabled={busy || remaining === 0} onClick={onProve}>
          {remaining === 0 ? "All ballots accepted ✓" : accepted === 0 ? `Prove and submit ${n} ballots` : `Prove the remaining ${remaining} ballots`}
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
            <b>{accepted} of {n}</b> ballots accepted{n < e.voters && <> ({e.voters.toLocaleString("en")} registered)</>}
            {b.wallMs != null && rows.length > 0 && <> in {fmtMs(b.wallMs)} ({((rows.length / b.wallMs) * 1000).toFixed(2)} proofs per second on {b.workers} worker{b.workers === 1 ? "" : "s"})</>}.
            {metrics.prove && metrics.accepted > 1 && (
              <>
                {" "}Prove time median {fmtMs(metrics.prove.median)}, p99 {fmtMs(metrics.prove.p99)}
                {metrics.busy != null && b.workers > 1 && <>; workers busy {(metrics.busy * 100).toFixed(0)} % of the time</>}
                {metrics.trend && Math.abs(metrics.trend.change) >= 0.1 && <>; the last 10 % took {metrics.trend.change > 0 ? "+" : ""}{(metrics.trend.change * 100).toFixed(0)} % compared with the first 10 %</>}.
              </>
            )}
            {b.tally.length > 0 && <> Tally so far: {b.tally.map((n, c) => `candidate ${c}: ${n}`).join(", ")}.</>}
          </p>
          {rows.length > 0 && (
            <p className="summary-line">
              {refused.length === 0 ? (
                <Status kind="pass">✓ {rootOk} of {rows.length} voter devices checked the registrar&apos;s signature and found their own registration in the signed voter list before proving</Status>
              ) : (
                <Status kind="fail">✗ {refused.length} voter device(s) refused to prove: {refusalText(refused[0].rootCheck!)}</Status>
              )}
            </p>
          )}
          {prove && (
            <p className="muted">
              Proving took {fmtMs(prove.avg)} on average (fastest {fmtMs(prove.min)}, slowest {fmtMs(prove.max)}); verifying {fmtMs(verify?.avg)}; each proof is {kib?.avg.toFixed(1)} KiB.
            </p>
          )}
          <details className="advanced" open={n <= TABLE_OPEN_MAX || undefined}>
          <summary>Ballots of the {n} voters who vote{n > TABLE_OPEN_MAX ? " (folded: many rows)" : ""}</summary>
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th className="num">voter</th>
                  <th className="num">vote</th>
                  <th>registrar root</th>
                  <th className="num">worker</th>
                  <th className="num">prove time</th>
                  <th className="num">verify time</th>
                  <th className="num">proof size</th>
                  <th>ballot box</th>
                </tr>
              </thead>
              <tbody>
                {e.participants.map((i) => {
                  const r = b.rows[i];
                  if (!r)
                    return (
                      <tr key={i}>
                        <td className="num">{i}</td>
                        <td colSpan={7} className="muted">{b.proving.includes(i) ? <><Spinner /> proving…</> : "waiting"}</td>
                      </tr>
                    );
                  return (
                    <tr key={i}>
                      <td className="num">{r.voter}</td>
                      <td className="num">{r.vote}</td>
                      <td>{r.rootCheck === "Ok(())" ? <Status kind="pass">checked ✓</Status> : r.rootCheck ? <Status kind="fail">refused</Status> : <span className="muted">–</span>}</td>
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
          </details>
        </>
      ) : null}
    </>
  );
}
