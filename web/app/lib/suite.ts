// Security test suite runner: sets up whatever the selected tests need (election, honest ballots,
// honest aggregate), runs each test, and grades it: PASS = the attack was rejected.

import { aggPlan, groupDepthFor, proveSeconds } from "./estimates";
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
  /** Aggregator build (avx512 | avx2 | none) of the suite's server jobs. */
  build?: string;
  startedAt?: number;
  finishedAt?: number;
};

export const emptySuite = (): SuiteState => ({ results: {}, running: null, selected: [], circuit: false });

/** Keys of all results the selection produces (circuit variants included). */
export function resultKeys(ids: string[], circuit: boolean): string[] {
  return TESTS.filter((t) => ids.includes(t.id)).flatMap((t) => (t.group === "batch" && circuit && t.circuit ? [t.id, `${t.id}:circuit`] : [t.id]));
}

/** The security tests' own election: 4 registered voters, 3 of them vote (an odd turnout, so groups of 2 give two groups). */
export const SUITE_DEPTH = 2;
export const SUITE_TURNOUT = 3;

/**
 * Group depth for the suite's honest aggregate of `n` ballots, so the group and merge tests have at least two groups
 * to attack: groups of 2 up to 8 ballots; one size smaller than a single group would be (9..32 ballots: 2 groups and
 * a merge, about as fast as one group); undefined when the plan already has several groups.
 */
export function suiteGroupDepth(n: number): number | undefined {
  if (n <= 8) return 1;
  return aggPlan(n).groups < 2 ? Math.max(1, groupDepthFor(n) - 1) : undefined;
}

/** Group tests (two groups, or two copies in two groups) need at least 3 ballots. */
export const GROUP_TEST_MIN_BALLOTS = 3;
export const isGroupTest = (t: TestDef) => (t.group === "aggregate" && !!t.groups) || (t.group === "batch" && t.kind === "duplicateAcrossGroups");
const notApplicable = (n: number) => `not applicable: needs at least two groups, so at least ${GROUP_TEST_MIN_BALLOTS} ballots (this election has ${n})`;

export function suiteSeconds(ids: string[], circuit: boolean, turnout: number, workers: number, freshElection: boolean): number {
  const sel = TESTS.filter((t) => ids.includes(t.id));
  let s = freshElection ? 2 : 0;
  for (const t of sel) s += t.estS + (t.group === "batch" && circuit && t.circuit ? t.estS : 0);
  if (sel.some(needsVotes)) s += proveSeconds(turnout, workers);
  // The honest aggregate of the test election: groups of 2, merged.
  if (sel.some((t) => t.group === "aggregate" || t.group === "receipt")) {
    s += aggPlan(turnout, undefined, 8, true, null, undefined, suiteGroupDepth(turnout) ?? null).seconds + 3;
  }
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
    /** Not applicable to this election (e.g. group tests with fewer than 3 ballots): neither passed nor failed. */
    skipped: rs.filter((r) => r.status === "skipped").length,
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
      log(S, "attacks", `security tests: creating a fresh test election (${2 ** SUITE_DEPTH} registered voters, ${SUITE_TURNOUT} vote)`);
      await createElection(S, SUITE_DEPTH, SUITE_TURNOUT);
    }
    const e = S.state.election!;
    out.depth = e.depth;
    log(S, "attacks", `security tests: ${resultKeys(opts.ids, opts.circuit).length} checks on election ${e.electionId} (depth ${e.depth})`);

    // 2. Voter-device package tests, then ballot tests that need no cast vote, against a voter
    //    who has not voted (if any).
    const target = e.participants.find((v) => !accepted().includes(v)) ?? e.participants[0];
    for (const t of tests) if (t.group === "package" && !t.server) await run(t.id, () => packageAttack(S, t.kind, target));
    for (const t of tests) if (t.group === "ballot" && !t.afterVoting) await run(t.id, () => ballotAttack(S, t.kind, target));

    // 3. Honest ballots, if anything below needs them.
    const later = tests.filter(needsVotes);
    if (later.length && accepted().length < e.participants.length) {
      log(S, "attacks", "security tests: casting the honest ballots needed by the remaining tests");
      try {
        await proveAll(S, opts.workers, "roundrobin");
        if (accepted().length < e.participants.length) throw new Error("not every honest ballot was accepted");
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
    const k = e.participants.length > 1 ? 1 : 0;
    const nBallots = accepted().length;
    for (const t of tests) {
      if (t.group !== "batch") continue;
      if (isGroupTest(t) && nBallots < GROUP_TEST_MIN_BALLOTS) {
        for (const key of resultKeys([t.id], opts.circuit)) done(key, { status: "skipped", detail: notApplicable(nBallots), ms: 0 });
        continue;
      }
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
        // At least two groups (and a merge), so the group and merge checks have something to attack.
        res = await aggregate(S, { aggregateAttacks: aggTests.length > 0, maxGroupDepth: suiteGroupDepth(accepted().length) });
        out.build = res.build?.simd ?? S.state.agg?.build?.simd ?? undefined;
        out.running = null;
      } catch (err) {
        if (err instanceof CancelledError) throw err;
        fail([...aggTests, ...rcTests], `prerequisite failed (honest aggregate): ${errText(err)}`);
        return;
      }
      for (const t of aggTests) {
        if (t.group !== "aggregate") continue;
        const a = res.attacks?.find((x) => x.name.includes(t.match));
        const oneGroup = (res.groups?.length ?? 1) < 2;
        if (!a && t.groups && oneGroup) done(t.id, { status: "skipped", detail: notApplicable(accepted().length), ms: 0 });
        else if (!a) done(t.id, { status: "error", detail: "the server returned no result for this check (rebuild the aggregator: npm run aggregator)", ms: 0 });
        else done(t.id, { status: a.rejected ? "pass" : "fail", detail: `${a.name}: ${a.detail}`, ms: 0 });
      }
      for (const t of rcTests) if (t.group === "receipt") await run(t.id, () => receiptAttack(S, t.kind, e.participants[0]));
    }
  } finally {
    out.running = null;
    out.finishedAt = Date.now();
    const sum = summarize(out);
    log(
      S, "attacks",
      `security tests finished: ${sum.pass} passed, ${sum.fail} FAILED, ${sum.error} could not run${sum.skipped ? `, ${sum.skipped} not applicable to this election` : ""}`,
      sum.fail ? "error" : sum.error ? "warn" : "info",
    );
    notify();
  }
}
