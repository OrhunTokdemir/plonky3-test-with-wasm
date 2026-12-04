// The summary verdict of a session: a few yes/no statements, each with what it means.

import { summarize, type SuiteState } from "./suite";
import { NUM_CANDIDATES, statementParts, type AppState } from "./types";

export type VerdictLine = { ok: boolean | null; label: string; meaning: string };

export function verdict(st: AppState, suite?: SuiteState): VerdictLine[] {
  const e = st.election;
  const rows = Object.values(st.ballots.rows);
  const accepted = rows.filter((r) => r.result === "Ok(())").length;
  const r = st.agg?.result;
  const sp = r ? statementParts(r.statement) : undefined;
  const tally = sp?.tally.slice(0, NUM_CANDIDATES);
  const n = e?.participants.length ?? 0;
  const countOk = sp && e && !st.agg?.loaded ? sp.count === accepted : null;
  const box = st.agg?.ballotBoxTally ?? [];
  const tallyOk = tally && box.length ? tally.every((n, i) => n === box[i]) : null;
  const rc = st.receipts;
  const rcOk = rc ? rc.filter((x) => x.ok).length : 0;
  const s = suite && Object.keys(suite.results).length ? summarize(suite) : null;
  const rootOk = rows.filter((x) => x.rootCheck === "Ok(())").length;
  return [
    {
      ok: e && rows.length ? rootOk === rows.length && rows.length === n : null,
      label: e && rows.length ? `${rootOk}/${n} voters verified the registrar's signed root before voting` : "Registrar root check: not run",
      meaning: "Before proving, each voter's device checked the registrar key against the published fingerprint, the ML-DSA-65 signature over (election id, depth, root), and that its own registration is in that signed list.",
    },
    {
      ok: e ? accepted === n : null,
      label: e ? `${accepted}/${n} ballots accepted${n < e.voters ? ` (${e.voters.toLocaleString("en")} registered)` : ""}` : "Ballots: not run",
      meaning: "Every voter who voted proved, in their own browser, that they are on the list, and the ballot box verified each proof.",
    },
    {
      ok: r ? r.verify === "Ok(())" : null,
      label: r ? (r.verify === "Ok(())" ? "Aggregate proof verified independently" : `Aggregate proof NOT verified: ${r.verify}`) : "Aggregate proof: not built",
      meaning: "The group proofs (and the merged proof) cover all ballots; verifier keys rebuilt from scratch accepted them, so the server cannot have cheated.",
    },
    {
      ok: countOk,
      label: sp ? `Ballot count in the proof: ${sp.count}${countOk === null ? "" : countOk ? " (matches the ballot box)" : ` (ballot box accepted ${accepted}!)`}` : "Ballot count: not available",
      meaning: "No accepted ballot was left out: the number of ballots the proof counts equals the number the ballot box accepted.",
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
      ok: s && s.total > s.skipped ? s.fail === 0 && s.error === 0 : null,
      label: s
        ? `Security tests: ${s.pass}/${s.total - s.skipped} attacks rejected${s.fail ? `, ${s.fail} ACCEPTED` : ""}${s.error ? `, ${s.error} could not run` : ""}${s.skipped ? `, ${s.skipped} not applicable` : ""}`
        : "Security tests: not run",
      meaning: "Forged voter lists, manipulated ballots, batches, aggregate proofs and receipts were all refused.",
    },
  ];
}
