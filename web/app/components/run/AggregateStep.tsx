"use client";

import { AGG_RAM_GB, AGG_SECONDS, fmtEstimate } from "../../lib/estimates";
import { clock, fmtBytes, fmtMs, hexDigest } from "../../lib/format";
import { AGG_PV, NUM_CANDIDATES, type AppState, type JobState } from "../../lib/types";
import { Explainer, Status } from "../Explainer";
import { Term } from "../Term";
import { CopyButton, KV, Spinner, useTicker } from "../ui";

export function JobLine({ job }: { job: JobState }) {
  const live = job.status === "queued" || job.status === "running";
  useTicker(live, 500);
  const elapsed = live && job.startedAt ? Date.now() - job.startedAt : job.elapsedMs;
  return (
    <p className="summary-line">
      {live && <Spinner />}Server job <span className="mono">{job.jobId.slice(0, 8)}</span> <CopyButton text={job.jobId} label="copy id" />: <b>{job.status}</b>
      {live && <> · now: {job.stage}</>} · {fmtMs(elapsed)}
      {job.retries > 0 && <span className="bad-text"> · connection problem, retry {job.retries}/10</span>}
      {job.error && <span className="bad-text"> · {job.error}</span>}
    </p>
  );
}

export function StageTable({ job }: { job: JobState }) {
  if (!job.stages.length) return null;
  const t0 = job.startedAt ?? job.stages[0].at;
  return (
    <div className="table-scroll">
      <table className="grid">
        <thead>
          <tr>
            <th>server stage</th>
            <th className="num">started</th>
            <th className="num">duration</th>
          </tr>
        </thead>
        <tbody>
          {job.stages.map((s, i) => {
            const next = job.stages[i + 1]?.at ?? job.finishedAt;
            return (
              <tr key={i}>
                <td>{s.name}</td>
                <td className="num">
                  {clock(s.at).slice(0, 8)} (+{((s.at - t0) / 1000).toFixed(1)} s)
                </td>
                <td className="num">{next ? fmtMs(next - s.at) : <><Spinner />running</>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function AggregateStep({ st, onAggregate, onResume, busy }: { st: AppState; onAggregate: () => void; onResume: () => void; busy: boolean }) {
  const e = st.election;
  const a = st.agg;
  const r = a?.result;
  const tally = r?.statement.slice(AGG_PV.TALLY, AGG_PV.TALLY + NUM_CANDIDATES);
  const depth = e?.depth ?? r?.depth ?? 3;
  return (
    <>
      <Explainer
        proves={<>All {2 ** depth} ballots were valid, came from this voter list and this election, no nullifier appears twice, and the <Term k="tally">tally</Term> is their exact sum. Anyone can check this with an independently derived <Term k="verifierKey">verifier key</Term>.</>}
        where="The server, natively (far too heavy for a browser); this page only starts the job and watches it"
        time={`${fmtEstimate(AGG_SECONDS[depth] ?? 400)}, up to ${AGG_RAM_GB[depth]} GB of server memory`}
      >
        All ballot proofs are sent to the server, which verifies them <i>inside</i> a recursive proof and produces one{" "}
        <Term k="aggregate">aggregate proof</Term>. It states the voter-list root, the election id, a{" "}
        <Term k="receiptRoot">receipt root</Term> over every counted (nullifier, vote), and the tally. A second, independent verifier then checks it.
      </Explainer>

      <div className="actions">
        <button className="btn primary big" disabled={busy} onClick={onAggregate}>
          {r ? "Build the aggregate proof again" : "Build aggregate proof"}
        </button>
        {a && !r && !busy && (
          <button className="btn" onClick={onResume} title="Check on the same server job again (it keeps running on the server)">
            Resume watching the job
          </button>
        )}
      </div>

      {a && (
        <>
          <h3>Progress</h3>
          <JobLine job={a} />
          <StageTable job={a} />
        </>
      )}

      {r && (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            {r.verify === "Ok(())" ? <Status kind="pass">Verified ✓</Status> : <Status kind="fail">Not verified ✗</Status>} {r.receipts.length} ballots → one proof of {fmtBytes(r.proofBytes)}, built in{" "}
            {fmtMs(r.aggregateMs)}.
          </p>
          <KV
            rows={[
              ["Independent verification", `${r.verify} (key derived in ${fmtMs(r.deriveMs)}, verified in ${fmtMs(r.verifyMs)})`],
              ["Server peak memory", r.peakRssKb ? fmtBytes(r.peakRssKb * 1024) : "–"],
              [
                "Tally in the proof",
                tally!
                  .map((n, c) => `candidate ${c}: ${n}${a.ballotBoxTally.length && a.ballotBoxTally[c] !== n ? ` (ballot box says ${a.ballotBoxTally[c]}!)` : ""}`)
                  .join(" · ") + (a.ballotBoxTally.length && tally!.every((n, c) => n === a.ballotBoxTally[c]) ? " (matches the ballot box)" : ""),
              ],
              ["Election id", r.statement[AGG_PV.ELECTION_ID]],
              ["Voter-list root", <span key="e" className="mono wrap small">{hexDigest(r.statement.slice(0, 8))}</span>],
              ["Receipt root", <span key="rr" className="mono wrap small">{hexDigest(r.statement.slice(AGG_PV.RECEIPT_ROOT, AGG_PV.RECEIPT_ROOT + 8))}</span>],
              ["Saved files", <span key="f" className="mono small">{r.proofFile} and {r.ballotFiles.length} ballots in {r.ballotDir}/</span>],
            ]}
          />
        </>
      )}
    </>
  );
}
