"use client";

import { useState } from "react";
import { BATCH_ATTACKS, RECEIPT_ATTACKS, type BatchAttack, type ReceiptAttack } from "../lib/attacks";
import { clock, fmtBytes, fmtMs, hexDigest } from "../lib/format";
import { AGG_PV, NUM_CANDIDATES, type AppState, type JobState } from "../lib/types";
import { AttacksTable } from "./AttacksTable";
import { CopyButton, KV, Section, Spinner, useTicker } from "./ui";

function JobLine({ job }: { job: JobState }) {
  const live = job.status === "queued" || job.status === "running";
  useTicker(live, 500);
  const elapsed = live && job.startedAt ? Date.now() - job.startedAt : job.elapsedMs;
  return (
    <p>
      {live && <Spinner />} job <span className="mono">{job.jobId}</span> <CopyButton text={job.jobId} /> · <b>{job.status}</b> · {job.stage} · {fmtMs(elapsed)}
      {job.retries > 0 && <span className="bad-text"> · status check retry {job.retries}</span>}
      {job.error && <span className="bad-text"> · {job.error}</span>}
    </p>
  );
}

function StageTable({ job }: { job: JobState }) {
  if (!job.stages.length) return null;
  const t0 = job.startedAt ?? job.stages[0].at;
  const end = job.finishedAt ?? Date.now();
  return (
    <div className="table-scroll">
      <table className="grid">
        <thead>
          <tr>
            <th>server stage</th>
            <th className="num">started</th>
            <th className="num">at</th>
            <th className="num">duration</th>
          </tr>
        </thead>
        <tbody>
          {job.stages.map((s, i) => {
            const next = job.stages[i + 1]?.at ?? (job.finishedAt ? end : undefined);
            return (
              <tr key={i}>
                <td>{s.name}</td>
                <td className="num">{clock(s.at).slice(0, 8)}</td>
                <td className="num">+{((s.at - t0) / 1000).toFixed(1)} s</td>
                <td className="num">{next ? fmtMs(next - s.at) : <><Spinner /> running</>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function AggregationTab({ st, allAccepted, onAggregate, onResume, onBatchAttack, onReceipts, onReceiptAttack, busy }: {
  st: AppState;
  allAccepted: boolean;
  onAggregate: (aggregateAttacks: boolean) => void;
  onResume: () => void;
  onBatchAttack: (kind: BatchAttack, k: number, skipPrechecks: boolean) => void;
  onReceipts: () => void;
  onReceiptAttack: (kind: ReceiptAttack, voter: number) => void;
  busy: boolean;
}) {
  const e = st.election;
  const a = st.agg;
  const r = a?.result;
  const [forged, setForged] = useState(true);
  const [batchKind, setBatchKind] = useState<BatchAttack>("tamperedProof");
  const [k, setK] = useState(1);
  const [skip, setSkip] = useState(false);
  const [rVoter, setRVoter] = useState(0);
  const voters = e?.voters ?? 0;
  const kk = Math.min(k, Math.max(0, voters - 1));
  const tally = r?.statement.slice(AGG_PV.TALLY, AGG_PV.TALLY + NUM_CANDIDATES);
  const canReceipts = !!r && !!e && !a?.loaded;
  const batchInfo = BATCH_ATTACKS.find((x) => x.kind === batchKind)!;

  return (
    <>
      <Section title="Recursive aggregation (native, background server job)">
        <p className="muted">
          All {voters || "2^depth"} ballot proofs are verified inside one recursive circuit on the server (never in wasm). The aggregate proves the
          eligibility root, the election id, the receipt root over every (nullifier, vote) and the tally. An independently derived verifier key then
          checks it.
        </p>
        <div className="controls">
          <label className="check">
            <input type="checkbox" checked={forged} onChange={(x) => setForged(x.target.checked)} disabled={busy} /> also try forged aggregates (aggregate
            attacks: flipped proof bytes, edited statements)
          </label>
          <button className="btn primary" disabled={busy || !allAccepted} onClick={() => onAggregate(forged)} title={allAccepted ? undefined : "needs every voter's ballot accepted (tab 2)"}>
            {r ? "Aggregate again" : "Start aggregation"}
          </button>
          {a && !r && !busy && a.status !== "done" && (
            <button className="btn" onClick={onResume}>Resume job</button>
          )}
          {!allAccepted && <span className="muted">needs all {voters} ballots accepted in tab 2</span>}
        </div>
        {a && <JobLine job={a} />}
        {a && <StageTable job={a} />}
      </Section>

      {r && (
        <Section title="Aggregate result">
          <KV
            rows={[
              ["Ballots aggregated", `${r.receipts.length} → 1 proof (depth ${r.depth})`],
              ["Aggregate proof", `${fmtBytes(r.proofBytes)}, built in ${fmtMs(r.aggregateMs)}`],
              ["Verifier key derived", fmtMs(r.deriveMs)],
              ["Independent verify", <span key="v" className={r.verify === "Ok(())" ? "ok-text" : "bad-text"}>{r.verify} ({fmtMs(r.verifyMs)})</span>],
              ["Aggregator peak RAM", r.peakRssKb ? fmtBytes(r.peakRssKb * 1024) : "–"],
              ["Election id", r.statement[AGG_PV.ELECTION_ID]],
              ["Eligibility root", <span key="e" className="mono wrap small">{hexDigest(r.statement.slice(0, 8))}</span>],
              ["Receipt root", <span key="rr" className="mono wrap small">{hexDigest(r.statement.slice(AGG_PV.RECEIPT_ROOT, AGG_PV.RECEIPT_ROOT + 8))}</span>],
              [
                "Tally (proof / ballot box)",
                tally!.map((n, c) => (
                  <span key={c} className={a.ballotBoxTally.length && a.ballotBoxTally[c] !== n ? "bad-text" : ""}>
                    c{c}: {n}{a.ballotBoxTally.length ? ` / ${a.ballotBoxTally[c]}` : ""}{c < NUM_CANDIDATES - 1 ? " · " : ""}
                  </span>
                )),
              ],
              ["Saved proof", <span key="f" className="mono small">{r.proofFile}</span>],
              ["Saved ballots", <span key="b" className="mono small">{r.ballotDir}/ ({r.ballotFiles.length} files)</span>],
            ]}
          />
        </Section>
      )}

      <Section title="Per-voter receipts (browser, wasm)">
        <p className="muted">Each voter checks that their own (nullifier, vote) is a leaf under the aggregate&apos;s receipt root, using their Merkle receipt path.</p>
        <div className="controls">
          <button className="btn" disabled={busy || !canReceipts} onClick={onReceipts}>Check receipts again</button>
          {a?.loaded && <span className="muted">loaded job: this page does not hold its ballots, so receipts cannot be checked</span>}
        </div>
        {st.receipts && (
          <>
            <p>
              <b>{st.receipts.filter((x) => x.ok).length}/{st.receipts.length}</b> voters found their ballot in the aggregate
            </p>
            <div className="table-scroll">
              <table className="grid">
                <thead>
                  <tr>
                    <th className="num">voter</th>
                    <th className="num">vote</th>
                    <th>in aggregate</th>
                    <th className="num">check ms</th>
                  </tr>
                </thead>
                <tbody>
                  {st.receipts.map((x) => (
                    <tr key={x.voter}>
                      <td className="num">{x.voter}</td>
                      <td className="num">{x.vote}</td>
                      <td>{x.ok == null ? <span className="muted">–</span> : x.ok ? <span className="ok-text">yes ✓</span> : <span className="bad-text">NO ✗</span>}</td>
                      <td className="num">{x.ok == null ? "–" : x.ms.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Section>

      <Section title="Attacks on aggregation and receipts (opt-in)">
        <h3>Batch attacks: send a bad batch to the aggregator</h3>
        <p className="muted">
          Each attempt is its own server job; the honest aggregate above is unaffected. With native pre-checks the aggregator rejects within seconds.
          Skipping them sends the bad batch straight into the recursive circuit, which must reject it on its own.
        </p>
        <div className="controls">
          <label>
            Attack{" "}
            <select value={batchKind} onChange={(x) => setBatchKind(x.target.value as BatchAttack)} disabled={busy}>
              {BATCH_ATTACKS.map((b) => (
                <option key={b.kind} value={b.kind}>{b.label}</option>
              ))}
            </select>
          </label>
          <label>
            k{" "}
            <select value={kk} onChange={(x) => setK(Number(x.target.value))} disabled={busy || !voters}>
              {Array.from({ length: voters }, (_, i) => (
                <option key={i} value={i}>{i}</option>
              ))}
            </select>
          </label>
          <label className="check">
            <input type="checkbox" checked={skip} onChange={(x) => setSkip(x.target.checked)} disabled={busy} /> skip native pre-checks (the recursive circuit must catch it)
          </label>
          <button className="btn" disabled={busy || !allAccepted} onClick={() => onBatchAttack(batchKind, kk, skip)} title={allAccepted ? undefined : "needs every voter's ballot accepted (tab 2)"}>
            Send bad batch
          </button>
        </div>
        <p className="muted small">{batchInfo.description} Expected: {skip ? "rejected by the recursive circuit" : batchInfo.expected}.</p>
        {st.attackJob && <JobLine job={st.attackJob} />}

        <h3>Receipt attacks: a voter claims something that is not in the aggregate</h3>
        <div className="controls">
          <label>
            Voter{" "}
            <select value={Math.min(rVoter, Math.max(0, voters - 1))} onChange={(x) => setRVoter(Number(x.target.value))} disabled={busy || !voters}>
              {Array.from({ length: voters }, (_, i) => (
                <option key={i} value={i}>{i}</option>
              ))}
            </select>
          </label>
          {RECEIPT_ATTACKS.map((x) => (
            <button key={x.kind} className="btn" disabled={busy || !canReceipts} onClick={() => onReceiptAttack(x.kind, Math.min(rVoter, voters - 1))} title={x.description}>
              {x.label}
            </button>
          ))}
          {!canReceipts && <span className="muted">needs a finished aggregate of this page&apos;s ballots</span>}
        </div>

        <h3>Results</h3>
        <AttacksTable rows={st.attacks} stages={["batch", "aggregate", "receipts"]} showStage />
      </Section>
    </>
  );
}
