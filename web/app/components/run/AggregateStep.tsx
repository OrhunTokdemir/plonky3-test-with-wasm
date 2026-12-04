"use client";

import type { ReactNode } from "react";
import { aggPlan, fmtEstimate, planText } from "../../lib/estimates";
import { clock, fmtBytes, fmtMs, hexDigest } from "../../lib/format";
import { cpuProtectionText } from "../../lib/report";
import { NUM_CANDIDATES, statementParts, type AggMergeNode, type AppState, type JobState } from "../../lib/types";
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

export function AggregateStep({ st, agg, cores, onAggregate, onResume, onRestart, busy }: {
  st: AppState;
  agg: { budgetGb: number; merge: boolean; parallel?: number | null };
  cores: number;
  onAggregate: () => void;
  onResume: () => void;
  onRestart: () => void;
  busy: boolean;
}) {
  const e = st.election;
  const a = st.agg;
  const r = a?.result;
  const turnout = e?.participants.length ?? r?.turnout ?? r?.receipts.length ?? 1;
  const plan = aggPlan(turnout, agg.budgetGb, cores, agg.merge, agg.parallel ?? null);
  const parts = r ? statementParts(r.statement) : undefined;
  const tally = parts?.tally.slice(0, NUM_CANDIDATES);
  const accepted = e ? Object.values(st.ballots.rows).filter((x) => x.result === "Ok(())").length : undefined;
  const failed = a && !r && !busy && (a.status === "error" || a.status === "cancelled");
  const groups = r?.groups ?? [];
  const verifyCmd = r?.proofDir ? `cargo run --release --bin verify-election -- ${r.proofDir}` : undefined;
  return (
    <>
      <Explainer
        proves={<>All {turnout.toLocaleString("en")} ballots were valid, came from this voter list and this election, no <Term k="nullifier">nullifier</Term> appears twice (inside a group or across groups), and the <Term k="tally">tally</Term> is their exact sum. Anyone can check this with independently derived <Term k="verifierKey">verifier keys</Term>.</>}
        where="The server, natively (far too heavy for a browser); this page only starts the job and watches it"
        time={`${fmtEstimate(plan.seconds)}, peak ≈${plan.ramGb.toFixed(1)} GB of server memory (${planText(plan)})`}
      >
        All ballot proofs are sent to the server. It sorts them by nullifier and splits them into <Term k="group">groups</Term>; each group proof
        verifies its ballots <i>inside</i> a recursive proof. The group proofs are then <Term k="merge">merged</Term> pairwise into one{" "}
        <Term k="aggregate">aggregate proof</Term>. It states the voter-list root, the election id, the ballot count, a receipt commitment over every
        counted (nullifier, vote), and the tally. A second, independent verifier then checks every proof.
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
        {failed && (
          <button className="btn" onClick={onRestart} title="Start a new server job that reuses the group proofs this job already finished (they are re-verified)">
            Restart, reusing finished groups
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

      {r && parts && (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            {r.verify === "Ok(())" ? <Status kind="pass">Verified ✓</Status> : <Status kind="fail">Not verified ✗</Status>} {parts.count.toLocaleString("en")} ballots →{" "}
            {groups.length > 1 ? `${groups.length} group proofs${r.merged ? " → one merged proof" : ""}` : "one proof"} of {fmtBytes(r.proofBytes)}, built in{" "}
            {fmtMs(r.aggregateMs + (r.merged?.mergeMs ?? 0))}.
          </p>
          <KV
            rows={[
              ["Independent verification", `${r.verify} (group key derived in ${fmtMs(r.deriveMs)}, ${groups.length || 1} group proof(s) verified in ${fmtMs(r.verifyMs)})`],
              ...(r.merged ? [["Merge tree", `${r.merged.verify} (${r.merged.levels.length} level(s); keys rebuilt and every merged proof checked in ${fmtMs(r.merged.deriveVerifyMs)})`] as [string, string]] : []),
              ["Aggregator build", r.build ? simdText(r.build.simd) : a?.build ? simdText(a.build.simd) : undefined],
              ["Memory budget", r.budgetGb != null ? `${r.budgetGb} GB${r.budgetRequestedGb && r.budgetRequestedGb > r.budgetGb ? ` (asked for ${r.budgetRequestedGb} GB, but only ${r.freeMemGb?.toFixed(1)} GB was free on the server)` : ""}, ${groups.length || 1} group(s), ${r.parallel ?? 1} at once` : undefined],
              ["CPU protection", cpuProtectionText(a)],
              ["Server peak memory", r.peakRssKb ? `${fmtBytes(r.peakRssKb * 1024)}${r.ram ? ` (prove ${kb(r.ram.proveKb)}, merge ${kb(r.ram.mergeKb)}, derive ${kb(r.ram.deriveKb)}, verify ${kb(r.ram.verifyKb)}, merge verify ${kb(r.ram.mergeVerifyKb)})` : ""}` : "–"],
              [
                "Ballot count in the proof",
                `${parts.count}${accepted !== undefined ? (accepted === parts.count ? " (matches the ballot box ✓)" : ` (ballot box accepted ${accepted} ✗)`) : ""}`,
              ],
              [
                "Tally in the proof",
                tally!
                  .map((n, c) => `candidate ${c}: ${n}${a.ballotBoxTally.length && a.ballotBoxTally[c] !== n ? ` (ballot box says ${a.ballotBoxTally[c]}!)` : ""}`)
                  .join(" · ") + (a.ballotBoxTally.length && tally!.every((n, c) => n === a.ballotBoxTally[c]) ? " (matches the ballot box)" : ""),
              ],
              ["Election id", parts.electionId],
              ["Voter-list root", <span key="e" className="mono wrap small">{hexDigest(parts.root)}</span>],
              ["Receipt commitment", <span key="rr" className="mono wrap small">{hexDigest(parts.commitment)}</span>],
              ["Final proof", r.proofFile
                ? <span key="fp" className="mono small">{r.proofFile}</span>
                : "none: the groups were kept separate (no merge), verify them together"],
              ["Saved in", r.proofDir ? <span key="f"><span className="mono small">{r.proofDir}/</span> <span className="muted">({r.proofFile ? "final.bin, " : ""}election.json, groups/, {r.merged ? "merges/, " : ""}{r.ballotFiles.length} ballots in ballots/, job.json)</span></span> : undefined],
              ...(verifyCmd ? [["Verify it yourself", <span key="v" className="mono small wrap">{verifyCmd} <CopyButton text={verifyCmd} /></span>] as [string, ReactNode]] : []),
            ]}
          />
          {groups.length > 0 && (
            <details className="advanced" open={groups.length <= 8 || undefined}>
              <summary>
                {groups.length} group proof{groups.length === 1 ? "" : "s"} ({2 ** (r.groupDepth ?? 0)} slots each{r.parallel && r.parallel > 1 ? `, ${r.parallel} proven at once` : ""})
              </summary>
              <div className="table-scroll">
                <table className="grid">
                  <thead>
                    <tr>
                      <th className="num">group</th>
                      <th className="num">ballots</th>
                      <th className="num">tally after</th>
                      <th className="num">prove time</th>
                      <th className="num">proof size</th>
                      <th>source</th>
                      <th>file</th>
                    </tr>
                  </thead>
                  <tbody>
                    {groups.map((g, i) => (
                      <tr key={i}>
                        <td className="num">{i}</td>
                        <td className="num">{g.ballots}</td>
                        <td className="num">{statementParts(g.statement).tally.join(" / ")}</td>
                        <td className="num">{g.resumed ? "–" : fmtMs(g.proveMs)}</td>
                        <td className="num">{fmtBytes(g.proofBytes)}</td>
                        <td>{g.resumed ? "reused from checkpoint" : "proven"}</td>
                        <td className="mono small">{g.proofFile}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}
          {r.merged && (
            <details className="advanced">
              <summary>Merge tree: {[groups.length, ...r.merged.levels.map((l) => l.length)].join(" → ")}</summary>
              <div className="table-scroll">
                <table className="grid">
                  <thead>
                    <tr>
                      <th className="num">level</th>
                      <th className="num">proofs</th>
                      <th className="num">ballots per proof</th>
                      <th className="num">merge time (sum · max)</th>
                      <th className="num">circuit build</th>
                      <th className="num">total size</th>
                    </tr>
                  </thead>
                  <tbody>
                    {r.merged.levels.map((l, i) => (
                      <tr key={i}>
                        <td className="num">{i + 1}</td>
                        <td className="num">{l.length}</td>
                        <td className="num">{l.map((n) => statementParts(n.statement).count).join(", ")}</td>
                        <td className="num">{mergeTimes(l)}</td>
                        <td className="num">{l.some((n) => n.buildMs != null) ? fmtMs(l.reduce((s, n) => s + (n.buildMs ?? 0), 0)) : "–"}</td>
                        <td className="num">{fmtBytes(l.reduce((s, n) => s + n.proofBytes, 0))}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </details>
          )}
        </>
      )}
    </>
  );
}

const kb = (x?: number) => (x ? fmtBytes(x * 1024) : "–");

/** "AVX-512 (vectorized field arithmetic)", … */
export function simdText(simd: string): string {
  return simd === "avx512" ? "AVX-512 (vectorized field arithmetic)" : simd === "avx2" ? "AVX2 (vectorized field arithmetic)" : "generic x86-64 (no vector code)";
}

/** "23.1 s · 12.0 s" for one merge level (sum and slowest), "–" from older aggregators. */
function mergeTimes(level: AggMergeNode[]): string {
  const t = level.filter((n) => !n.carried && n.proveMs != null).map((n) => n.proveMs!);
  if (!t.length) return level.every((n) => n.carried) ? "carried up" : "–";
  return `${fmtMs(t.reduce((a, b) => a + b, 0))} · ${fmtMs(Math.max(...t))}${level.some((n) => n.carried) ? " (+1 carried)" : ""}`;
}
