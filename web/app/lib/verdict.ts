// The summary verdict of a session: a few yes/no statements, each with what it means.

import { summarize, type SuiteState } from "./suite";
import { AGG_PV, NUM_CANDIDATES, type AppState } from "./types";

export type VerdictLine = { ok: boolean | null; label: string; meaning: string };

export function verdict(st: AppState, suite?: SuiteState): VerdictLine[] {
  const e = st.election;
  const rows = Object.values(st.ballots.rows);
  const accepted = rows.filter((r) => r.result === "Ok(())").length;
  const r = st.agg?.result;
  const tally = r?.statement.slice(AGG_PV.TALLY, AGG_PV.TALLY + NUM_CANDIDATES);
  const box = st.agg?.ballotBoxTally ?? [];
  const tallyOk = tally && box.length ? tally.every((n, i) => n === box[i]) : null;
  const rc = st.receipts;
  const rcOk = rc ? rc.filter((x) => x.ok).length : 0;
  const s = suite && Object.keys(suite.results).length ? summarize(suite) : null;
  const rootOk = rows.filter((x) => x.rootCheck === "Ok(())").length;
  return [
    {
      ok: e && rows.length ? rootOk === rows.length && rows.length === e.voters : null,
      label: e && rows.length ? `${rootOk}/${e.voters} voters verified the registrar's signed root before voting` : "Registrar root check: not run",
      meaning: "Before proving, each voter's device checked the registrar key against the published fingerprint, the ML-DSA-65 signature over (election id, depth, root), and that its own registration is in that signed list.",
    },
    {
      ok: e ? accepted === e.voters : null,
      label: e ? `${accepted}/${e.voters} ballots accepted` : "Ballots: not run",
      meaning: "Every registered voter proved, in their own browser, that they are on the list, and the ballot box verified each proof.",
    },
    {
      ok: r ? r.verify === "Ok(())" : null,
      label: r ? (r.verify === "Ok(())" ? "Aggregate proof verified independently" : `Aggregate proof NOT verified: ${r.verify}`) : "Aggregate proof: not built",
      meaning: "One proof covers all ballots; a verifier key rebuilt from scratch accepted it, so the server cannot have cheated.",
    },
    {
      ok: tallyOk,
      label: tally ? `Tally in the proof ${tally.join(" / ")}${box.length ? ` ${tallyOk ? "matches" : "does NOT match"} the ballot box` : ""}` : "Tally: not available",
      meaning: "The result stated in the aggregate proof is exactly the count of the accepted ballots.",
    },
    {
      ok: rc ? rcOk === rc.length : null,
      label: rc ? `${rcOk}/${rc.length} voters found their own ballot` : "Receipts: not checked",
      meaning: "Each voter checked, with a personal receipt, that their own vote is inside the aggregate, without seeing other votes.",
    },
    {
      ok: s ? s.fail === 0 && s.error === 0 : null,
      label: s ? `Security tests: ${s.pass}/${s.total} attacks rejected${s.fail ? `, ${s.fail} ACCEPTED` : ""}${s.error ? `, ${s.error} could not run` : ""}` : "Security tests: not run",
      meaning: "Forged voter lists, manipulated ballots, batches, aggregate proofs and receipts were all refused.",
    },
  ];
}
