// Security test suite runner: sets up whatever the selected tests need (election, honest ballots,
// honest aggregate), runs each test, and grades it: PASS = the attack was rejected.

import { AGG_SECONDS, proveSeconds } from "./estimates";
import { aggregate, ballotAttack, batchAttack, createElection, log, packageAttack, proveAll, receiptAttack, type Session } from "./stages";
import { TESTS, type TestDef } from "./tests";
import type { AttackRow, TestResult } from "./types";
import { CancelledError, errText } from "./workers";

export type SuiteState = {
  results: Record<string, TestResult>;
  /** Result key currently running ("<id>" or "<id>:circuit"). */
  running: string | null;
  selected: string[];
  circuit: boolean;
  depth?: number;
  source?: "fresh" | "run";
  startedAt?: number;
  finishedAt?: number;
};

export const emptySuite = (): SuiteState => ({ results: {}, running: null, selected: [], circuit: false });

/** Keys of all results the selection produces (circuit variants included). */
export function resultKeys(ids: string[], circuit: boolean): string[] {
  return TESTS.filter((t) => ids.includes(t.id)).flatMap((t) => (t.group === "batch" && circuit && t.circuit ? [t.id, `${t.id}:circuit`] : [t.id]));
}

export function suiteSeconds(ids: string[], circuit: boolean, depth: number, workers: number, freshElection: boolean): number {
  const sel = TESTS.filter((t) => ids.includes(t.id));
  let s = freshElection ? 2 : 0;
  for (const t of sel) s += t.estS + (t.group === "batch" && circuit && t.circuit ? t.estS : 0);
  if (sel.some(needsVotes)) s += proveSeconds(depth, workers);
  if (sel.some((t) => t.group === "aggregate" || t.group === "receipt")) s += (AGG_SECONDS[depth] ?? 400) + 3;
  return s;
}

/** Tests that need every voter's honest ballot first. */
const needsVotes = (t: TestDef) => (t.group === "ballot" ? !!t.afterVoting : t.group === "package" ? !!t.server : true);

export function summarize(suite: SuiteState) {
  const rs = Object.values(suite.results);
  return {
    pass: rs.filter((r) => r.status === "pass").length,
    fail: rs.filter((r) => r.status === "fail").length,
    error: rs.filter((r) => r.status === "error").length,
    total: rs.length,
  };
}

export async function runSuite(S: Session, out: SuiteState, notify: () => void, opts: { ids: string[]; circuit: boolean; fresh: boolean; workers: number }) {
  const tests = TESTS.filter((t) => opts.ids.includes(t.id));
  Object.assign(out, { results: {}, running: null, selected: opts.ids, circuit: opts.circuit, source: opts.fresh ? "fresh" : "run", startedAt: Date.now(), finishedAt: undefined });
  notify();
  const done = (key: string, r: Omit<TestResult, "at">) => {
    out.results[key] = { ...r, at: Date.now() };
    notify();
  };
  const fail = (list: TestDef[], why: string) => {
    for (const k of resultKeys(list.map((t) => t.id), opts.circuit)) if (!out.results[k]) done(k, { status: "error", detail: why, ms: 0 });
  };
  async function run(key: string, fn: () => Promise<AttackRow>) {
    out.running = key;
    notify();
    const t0 = performance.now();
    try {
      const row = await fn();
      done(key, { status: row.rejected === true ? "pass" : row.rejected === false ? "fail" : "error", detail: row.result, ms: performance.now() - t0 });
    } catch (e) {
      if (e instanceof CancelledError) throw e;
      done(key, { status: "error", detail: `could not run: ${errText(e)}`, ms: performance.now() - t0 });
    } finally {
      out.running = null;
    }
  }
  const accepted = () => Object.values(S.state.ballots.rows).filter((r) => r.result === "Ok(())").map((r) => r.voter);

  try {
    // 1. Election.
    if (opts.fresh || !S.state.election) {
      log(S, "attacks", "security tests: creating a fresh depth-1 test election");
      await createElection(S, 1);
    }
    const e = S.state.election!;
    out.depth = e.depth;
    log(S, "attacks", `security tests: ${resultKeys(opts.ids, opts.circuit).length} checks on election ${e.electionId} (depth ${e.depth})`);

    // 2. Voter-device package tests, then ballot tests that need no cast vote, against a voter
    //    who has not voted (if any).
    const target = Array.from({ length: e.voters }, (_, v) => v).find((v) => !accepted().includes(v)) ?? 0;
    for (const t of tests) if (t.group === "package" && !t.server) await run(t.id, () => packageAttack(S, t.kind, target));
    for (const t of tests) if (t.group === "ballot" && !t.afterVoting) await run(t.id, () => ballotAttack(S, t.kind, target));

    // 3. Honest ballots, if anything below needs them.
    const later = tests.filter(needsVotes);
    if (later.length && accepted().length < e.voters) {
      log(S, "attacks", "security tests: casting the honest ballots needed by the remaining tests");
      try {
        await proveAll(S, opts.workers, "roundrobin");
        if (accepted().length < e.voters) throw new Error("not every honest ballot was accepted");
      } catch (err) {
        if (err instanceof CancelledError) throw err;
        fail(later, `prerequisite failed (honest ballots): ${errText(err)}`);
        return;
      }
    }
    const voted = accepted()[0] ?? 0;
    for (const t of tests) if (t.group === "ballot" && t.afterVoting) await run(t.id, () => ballotAttack(S, t.kind, voted));
    for (const t of tests) if (t.group === "package" && t.server) await run(t.id, () => packageAttack(S, t.kind, voted));

    // 4. Bad batches.
    const k = e.voters > 1 ? 1 : 0;
    for (const t of tests) {
      if (t.group !== "batch") continue;
      await run(t.id, () => batchAttack(S, t.kind, k, false));
      if (opts.circuit && t.circuit) await run(`${t.id}:circuit`, () => batchAttack(S, t.kind, k, true));
    }

    // 5. Honest aggregate (+ forged aggregates), then receipts.
    const aggTests = tests.filter((t) => t.group === "aggregate");
    const rcTests = tests.filter((t) => t.group === "receipt");
    if (aggTests.length || rcTests.length) {
      let res;
      try {
        log(S, "attacks", `security tests: building the honest aggregate${aggTests.length ? " and trying forged ones" : ""} (server job)`);
        out.running = "aggregate";
        notify();
        res = await aggregate(S, { aggregateAttacks: aggTests.length > 0 });
        out.running = null;
      } catch (err) {
        if (err instanceof CancelledError) throw err;
        fail([...aggTests, ...rcTests], `prerequisite failed (honest aggregate): ${errText(err)}`);
        return;
      }
      for (const t of aggTests) {
        if (t.group !== "aggregate") continue;
        const a = res.attacks?.find((x) => x.name.includes(t.match));
        if (!a) done(t.id, { status: "error", detail: "the server returned no result for this check (rebuild the aggregator: npm run aggregator)", ms: 0 });
        else done(t.id, { status: a.rejected ? "pass" : "fail", detail: `${a.name}: ${a.detail}`, ms: 0 });
      }
      for (const t of rcTests) if (t.group === "receipt") await run(t.id, () => receiptAttack(S, t.kind, 0));
    }
  } finally {
    out.running = null;
    out.finishedAt = Date.now();
    const sum = summarize(out);
    log(S, "attacks", `security tests finished: ${sum.pass} passed, ${sum.fail} FAILED, ${sum.error} could not run`, sum.fail ? "error" : sum.error ? "warn" : "info");
    notify();
  }
}
