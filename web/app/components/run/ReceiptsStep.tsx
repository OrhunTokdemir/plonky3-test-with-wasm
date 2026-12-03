"use client";

import type { AppState } from "../../lib/types";
import type { VerdictLine } from "../../lib/verdict";
import { Explainer, Status } from "../Explainer";
import { Term } from "../Term";
import { VerdictCard } from "../VerdictCard";

export function ReceiptsStep({ st, verdict, onReceipts, onReports, busy }: {
  st: AppState;
  verdict: VerdictLine[];
  onReceipts: () => void;
  onReports: () => void;
  busy: boolean;
}) {
  const rc = st.receipts;
  const loaded = st.agg?.loaded;
  return (
    <>
      <Explainer
        proves="Every voter can confirm their own vote was counted, and nobody else's vote is revealed to them."
        where="Your browser, in a fresh worker that plays the voter's own device"
        time="Well under a second"
      >
        Each voter receives a <Term k="receipt">receipt</Term>: a short Merkle path in their group and the group number. With it, the voter checks
        that exactly their own (<Term k="nullifier">nullifier</Term>, vote) is under their group&apos;s <Term k="receiptRoot">receipt root</Term>,
        and that the published group roots hash to the receipt commitment inside the proof. This ran automatically after the aggregate was built.
      </Explainer>

      <div className="actions">
        <button className="btn" disabled={busy || !st.agg?.result || loaded} onClick={onReceipts}>
          Check all receipts again
        </button>
        {loaded && <span className="muted">This aggregate was loaded by job id; this page does not hold its ballots, so receipts cannot be checked.</span>}
      </div>

      {rc && (
        <>
          <h3>Result</h3>
          <p className="summary-line">
            <b>{rc.filter((x) => x.ok).length} of {rc.length}</b> voters found their own ballot in the aggregate.
          </p>
          <details className="advanced" open={rc.length <= 64 || undefined}>
          <summary>Receipt check of each voter{rc.length > 64 ? " (folded: many rows)" : ""}</summary>
          <div className="table-scroll">
            <table className="grid">
              <thead>
                <tr>
                  <th className="num">voter</th>
                  <th className="num">vote</th>
                  <th>found in the aggregate</th>
                  <th className="num">check time</th>
                </tr>
              </thead>
              <tbody>
                {rc.map((x) => (
                  <tr key={x.voter}>
                    <td className="num">{x.voter}</td>
                    <td className="num">{x.vote}</td>
                    <td>{x.ok == null ? <Status kind="idle">waiting</Status> : x.ok ? <Status kind="pass">yes ✓</Status> : <Status kind="fail">NO ✗</Status>}</td>
                    <td className="num">{x.ok == null ? "–" : `${x.ms.toFixed(1)} ms`}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          </details>
        </>
      )}

      <VerdictCard lines={verdict} onReports={onReports} />
    </>
  );
}
