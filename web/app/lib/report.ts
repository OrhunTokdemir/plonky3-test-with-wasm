// Test reports: a typed, self-describing snapshot of one run, exportable as JSON, a
// self-contained HTML page (printable to PDF) and an Excel workbook (./xlsx.ts). Reports are
// also kept as run history in localStorage and can be re-imported to compare runs.

import { fmtBytes, fmtMs, hexDigest, stamp, stats, type Stats } from "./format";
import { GLOSSARY } from "./glossary";
import type { SuiteState } from "./suite";
import { TESTS } from "./tests";
import { NUM_CANDIDATES, simdLabel, statementParts, type AggRam, type AppState, type AttackStage, type BenchRow, type CpuSettings, type ServerInfo, type SweepRow, type TestStatus } from "./types";

/** What the thermal guard did during a job (job fields; reports keep the same names). */
export type CpuRun = {
  cpu?: CpuSettings; runShare?: number; stoppedMs?: number; hardStops?: number; cpuSensor?: string | null; guardUnavailable?: string;
  tempSeries?: { at: number; pkg: number; max: number }[];
};

/** "thermal guard off · low priority", "thermal guard (experimental): ran 72% of the time, …", … */
export function cpuProtectionText(r: CpuRun | undefined): string | undefined {
  const cpu = r?.cpu;
  if (!cpu || typeof cpu.lowerC !== "number") return cpu ? "older report (thermal guard v1)" : undefined;
  const prio = cpu.lowPriority ? "low priority" : "normal priority";
  const peak = r.tempSeries?.length ? `, hottest ${Math.round(Math.max(...r.tempSeries.map((p) => p.max)))} °C` : "";
  if (!cpu.thermalGuard && !r.stoppedMs) return `thermal guard off${peak} · ${prio}`;
  const unavailable = r.guardUnavailable ? `; unavailable at the start (${r.guardUnavailable})` : "";
  const share = r.runShare != null ? `ran ${Math.round(r.runShare * 100)}% of the time` : "running";
  const stopped = r.stoppedMs ? `, stopped ${fmtMs(r.stoppedMs)} in all (stage times include it)` : ", never slowed down";
  const hard = r.hardStops ? `, upper limit hit ${r.hardStops}×` : "";
  return `thermal guard (experimental): ${share}${stopped}${hard}${peak} · holds ${cpu.lowerC} °C, stops at ${cpu.upperC} °C${unavailable} · ${prio}`;
}

import { aggMetrics, dist, MIN_HISTOGRAM, provingMetrics, type AggMetrics, type Bin, type Dist, type GroupRow, type MergeRow, type ProvingMetrics, type Trend } from "./distribution";
import { SERIES_LIGHT, thermalSvg } from "./thermalChart";
import { verdict as computeVerdict } from "./verdict";

export const REPORT_SCHEMA = "voter-stark-report/v1";

export type PhaseReport = {
  name: string;
  workers: number;
  voters: number;
  setupMs: number;
  wallMs: number;
  proofsPerSec: number;
  prove: Stats | null;
  verify: Stats | null;
  avgProofKiB: number | null;
  /** `doneMs`: when the ballot was accepted, ms after proving started (newer reports). */
  ballots: { voter: number; worker: number; vote: number; proveMs: number; verifyMs: number; kib: number; result: string; doneMs?: number }[];
  /** Derived from `ballots` (newer reports; recomputed on display, so older reports get it too). */
  metrics?: ProvingMetrics;
  /** Only in reports from the earlier UI. */
  attacks?: { attack: string; result: string }[];
  tally: number[];
};

export type SuiteReport = {
  startedAt?: string;
  /** Aggregator build of its server jobs (newer reports). */
  build?: string;
  depth?: number;
  source?: string;
  circuit: boolean;
  tests: { id: string; group: string; title: string; variant: "pre-check" | "circuit alone" | ""; what: string; why: string; expected: string; status: TestStatus; detail: string; ms: number }[];
};

export type AttackReport = { stage: AttackStage; attack: string; expected: string; rejected: boolean | null; result: string; at: string };

/** Leaves kept in a report (a depth-16 voter list has 65 536; reports live in localStorage). */
const REPORT_LEAVES = 1024;

export type Report = {
  schema: typeof REPORT_SCHEMA;
  id: string;
  createdAt: string;
  source: "local" | "imported";
  fileName?: string;
  kind: "run" | "loaded";
  /** `voters` = registered voters; `turnout` = ballots cast (older reports: all voters). */
  settings: { depth: number; voters: number; workers: number; baseline?: boolean; turnout?: number };
  deviceNotes?: string;
  server?: ServerInfo;
  outcome: "passed" | "failed" | "incomplete";
  /**
   * Aggregator build (vector code: avx512 | avx2 | none) the server jobs of this report ran on; from the jobs,
   * else the server's build at report time. Not private (it identifies no machine). Newer reports only.
   */
  aggregatorBuild?: string;
  steps: { step: string; status: string; durationMs: number | null; error?: string }[];
  setup?: { electionId: number; root: string; signatureBytes: number; registrarFingerprint?: string; setupMs: number; leaves: string[] };
  phases: PhaseReport[];
  benchmark?: { label: string; workers: number; ballots: number; wallMs: number; proofsPerSec: number; proveAvgMs: number; verifyAvgMs: number }[];
  attacks?: AttackReport[];
  verdict?: { ok: boolean | null; label: string; meaning: string }[];
  suite?: SuiteReport;
  sweep?: SweepRow[];
  aggregation?: {
    jobId: string;
    status: string;
    totalMs: number | null;
    stages: { stage: string; startS: number; durationS: number | null }[];
    aggregateMs?: number;
    /** Vector instructions of the aggregator build (avx512 | avx2 | none). */
    simd?: string;
    deriveMs?: number;
    verifyMs?: number;
    proofBytes?: number;
    peakRssKb?: number;
    verify?: string;
    electionId?: number;
    eligibilityRoot?: string;
    /** Receipt root (one group) or receipt commitment over all group roots (newer reports). */
    receiptRoot?: string;
    tally?: number[];
    ballotCount?: number;
    groups?: number;
    groupSize?: number;
    parallel?: number;
    mergeLevels?: number;
    mergeMs?: number;
    mergeVerify?: string;
    ram?: AggRam;
    /** Per group and per merge node (newer reports; merge times only from newer aggregators). */
    groupRows?: GroupRow[];
    mergeRows?: MergeRow[];
    /** Derived from the rows and stages (recomputed on display). */
    metrics?: AggMetrics;
    /** CPU settings of the job, what the thermal guard did, and the temperature every 10 s (newer reports). */
    cpu?: CpuSettings;
    runShare?: number;
    stoppedMs?: number;
    hardStops?: number;
    cpuSensor?: string | null;
    guardUnavailable?: string;
    tempSeries?: { at: number; pkg: number; max: number }[];
    ballotBoxTally: number[];
    proofFile?: string;
    ballotDir?: string;
  };
  receipts?: { checked: number; passed: number; tamperRejected?: boolean; rows: { voter: number; vote: number; ms: number; ok: boolean | null }[] };
  errors: string[];
  log?: string[];
};

function suiteReport(suite: SuiteState): SuiteReport {
  const tests: SuiteReport["tests"] = [];
  for (const t of TESTS) {
    for (const [key, variant] of [[t.id, t.group === "batch" ? "pre-check" : ""], [`${t.id}:circuit`, "circuit alone"]] as const) {
      const r = suite.results[key];
      if (!r) continue;
      tests.push({ id: key, group: t.group, title: t.title, variant, what: t.what, why: t.why, expected: t.expected, status: r.status, detail: r.detail, ms: r.ms });
    }
  }
  return { startedAt: suite.startedAt ? new Date(suite.startedAt).toISOString() : undefined, build: suite.build, depth: suite.depth, source: suite.source, circuit: suite.circuit, tests };
}

export function buildReport(
  st: AppState,
  opts: { id: string; server?: ServerInfo | null; deviceNotes?: string; includePrivate: boolean; suite?: SuiteState; benchmark?: BenchRow[]; sweep?: SweepRow[] },
): Report {
  const e = st.election;
  const b = st.ballots;
  const rows = Object.values(b.rows).sort((x, y) => x.voter - y.voter);
  const accepted = rows.filter((r) => r.result === "Ok(())").length;
  const phases: PhaseReport[] = rows.length
    ? [{
        name: "Ballots", workers: b.workers, voters: e?.voters ?? rows.length, setupMs: e?.setupMs ?? 0, wallMs: b.wallMs ?? 0,
        proofsPerSec: rows.length && b.wallMs ? (rows.length / b.wallMs) * 1000 : 0,
        prove: stats(rows.map((r) => r.proveMs)), verify: stats(rows.map((r) => r.verifyMs)), avgProofKiB: stats(rows.map((r) => r.kib))?.avg ?? null,
        ballots: rows.map(({ voter, worker, vote, proveMs, verifyMs, kib, result, doneMs }) => ({ voter, worker, vote, proveMs, verifyMs, kib, result, doneMs })), tally: b.tally,
        metrics: provingMetrics(rows, b.wallMs ?? 0, b.workers),
      }]
    : [];
  let aggregation: Report["aggregation"];
  if (st.agg) {
    const a = st.agg;
    const r = a.result;
    const t0 = a.startedAt ?? a.stages[0]?.at ?? 0;
    const end = a.finishedAt ?? Date.now();
    const sp = r ? statementParts(r.statement) : undefined;
    aggregation = {
      jobId: a.jobId,
      status: a.status,
      totalMs: a.startedAt ? end - a.startedAt : null,
      stages: a.stages.map((s, i) => ({ stage: s.name, startS: (s.at - t0) / 1000, durationS: a.stages[i + 1] ? (a.stages[i + 1].at - s.at) / 1000 : null })),
      ballotBoxTally: a.ballotBoxTally,
      ...(a.cpu
        ? { cpu: a.cpu, runShare: a.runShare, stoppedMs: a.stoppedMs ?? 0, hardStops: a.hardStops ?? 0, cpuSensor: a.cpuSensor, guardUnavailable: a.guardUnavailable, tempSeries: a.tempSeries }
        : {}),
      ...(r
        ? {
            aggregateMs: r.aggregateMs, simd: r.build?.simd ?? a.build?.simd ?? undefined, deriveMs: r.deriveMs, verifyMs: r.verifyMs, proofBytes: r.proofBytes, peakRssKb: r.peakRssKb,
            verify: r.verify, electionId: sp!.electionId, eligibilityRoot: hexDigest(sp!.root), receiptRoot: hexDigest(sp!.commitment),
            tally: sp!.tally.slice(0, NUM_CANDIDATES), proofFile: r.proofFile, ballotDir: r.ballotDir, ballotCount: sp!.count,
            groups: r.groups?.length, groupSize: r.groupDepth != null ? 2 ** r.groupDepth : undefined, parallel: r.parallel,
            mergeLevels: r.merged?.levels.length, mergeMs: r.merged?.mergeMs, mergeVerify: r.merged?.verify, ram: r.ram,
            groupRows: r.groups?.map((g, index) => ({ index, ballots: g.ballots, proveMs: g.proveMs, proofBytes: g.proofBytes, resumed: g.resumed })),
            mergeRows: r.merged?.levels.flatMap((level, li) =>
              level.map((m, index) => ({ level: li + 1, index, carried: !!m.carried, buildMs: m.buildMs, proveMs: m.proveMs, verifyMs: m.verifyMs, proofBytes: m.proofBytes })),
            ),
          }
        : {}),
    };
    aggregation.metrics = aggMetricsOf(aggregation);
  }
  let receipts: Report["receipts"];
  if (st.receipts) {
    const rr = st.receipts;
    receipts = { checked: rr.filter((r) => r.ok !== null).length, passed: rr.filter((r) => r.ok).length, rows: rr.map(({ voter, vote, ms, ok }) => ({ voter, vote, ms, ok })) };
  }
  const suite = opts.suite && Object.keys(opts.suite.results).length ? suiteReport(opts.suite) : undefined;
  const bench = opts.benchmark ?? st.benchmark;
  const attacks: AttackReport[] = st.attacks.map((a) => ({ stage: a.stage, attack: a.attack, expected: a.expected, rejected: a.rejected, result: a.result, at: new Date(a.at).toISOString() }));
  const errors = st.log.filter((l) => l.level === "error" && l.stage !== "attacks").map((l) => `[${l.stage}] ${l.text}`);
  const breached = attacks.filter((a) => a.rejected === false);
  errors.push(...breached.map((a) => `attack ACCEPTED (vulnerability): [${a.stage}] ${a.attack}`));
  for (const t of suite?.tests ?? []) if (t.status === "fail") errors.push(`security test FAILED (attack accepted): ${t.title}${t.variant ? ` (${t.variant})` : ""}`);

  const status = (done: boolean, started: boolean) => (done ? "done" : started ? "partial" : "not run");
  const steps: Report["steps"] = [
    { step: "1 Setup (Merkle tree + signed root)", status: status(!!e, false), durationMs: e?.setupMs ?? null },
    { step: "2 Ballots (prove + verify)", status: status(!!e && accepted === e.participants.length, rows.length > 0), durationMs: b.wallMs ?? null },
    { step: "3 Aggregation (server job)", status: st.agg ? (st.agg.result ? "done" : st.agg.status) : "not run", durationMs: aggregation?.totalMs ?? null, ...(st.agg?.error ? { error: st.agg.error } : {}) },
    { step: "4 Receipts", status: receipts ? status(receipts.checked === receipts.rows.length, true) : "not run", durationMs: receipts ? receipts.rows.reduce((s, r) => s + r.ms, 0) : null },
  ];
  const verified = aggregation?.verify === "Ok(())";
  const receiptsOk = !!receipts && receipts.passed === receipts.rows.length;
  const outcome: Report["outcome"] =
    breached.length || errors.length || suite?.tests.some((t) => t.status === "fail") || (aggregation?.verify && !verified) || (receipts && receipts.checked === receipts.rows.length && !receiptsOk)
      ? "failed"
      : verified && receiptsOk
        ? "passed"
        : "incomplete";
  return {
    schema: REPORT_SCHEMA,
    id: opts.id,
    createdAt: new Date(e?.createdAt ?? Date.now()).toISOString(),
    source: "local",
    kind: st.agg?.loaded ? "loaded" : "run",
    settings: {
      depth: e?.depth ?? st.agg?.result?.depth ?? 0, voters: e?.voters ?? st.agg?.result?.receipts.length ?? 0, workers: b.workers,
      turnout: e?.participants.length ?? st.agg?.result?.turnout,
    },
    ...(opts.includePrivate && opts.deviceNotes?.trim() ? { deviceNotes: opts.deviceNotes.trim() } : {}),
    ...(opts.includePrivate && opts.server ? { server: opts.server } : {}),
    outcome,
    ...(() => {
      const fromServer = opts.server?.aggregatorBuild && "simd" in opts.server.aggregatorBuild ? opts.server.aggregatorBuild.simd : undefined;
      const b = aggregation?.simd ?? st.agg?.build?.simd ?? opts.suite?.build ?? opts.sweep?.find((x) => x.simd)?.simd ?? fromServer;
      return b ? { aggregatorBuild: b } : {};
    })(),
    steps,
    ...(e ? { setup: { electionId: e.electionId, root: hexDigest(e.root), signatureBytes: e.rootSignature.length, registrarFingerprint: e.fingerprint, setupMs: e.setupMs, leaves: Array.from({ length: Math.min(e.voters, REPORT_LEAVES) }, (_, i) => hexDigest(e.leaves.slice(i * 8, i * 8 + 8))) } } : {}),
    phases,
    ...(bench.length ? { benchmark: bench } : {}),
    attacks,
    verdict: computeVerdict(st, opts.suite),
    ...(suite ? { suite } : {}),
    ...(opts.sweep?.length ? { sweep: opts.sweep } : {}),
    aggregation,
    receipts,
    errors,
    log: st.log.map((l) => `${new Date(l.at).toISOString()} [${l.stage}] ${l.level === "info" ? "" : l.level.toUpperCase() + " "}${l.text}`),
  };
}

/** Strip private data from a report (device notes, server info) when the toggle is off. */
export function withoutPrivate(r: Report): Report {
  const { deviceNotes: _d, server: _s, ...rest } = r;
  return rest;
}

// ---------------------------------------------------------------------------------------------
// History (localStorage, best effort).

const HISTORY_KEY = "voter-stark-history-v1";
export const HISTORY_MAX = 20;

export function loadHistory(): Report[] {
  try {
    const raw = localStorage.getItem(HISTORY_KEY);
    const xs = raw ? JSON.parse(raw) : [];
    return Array.isArray(xs) ? xs.filter(isReport) : [];
  } catch {
    return [];
  }
}

export function saveHistory(reports: Report[]) {
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(reports.slice(0, HISTORY_MAX).map(({ log: _l, ...r }) => r)));
  } catch {
    // Storage full or blocked: history just isn't persisted.
  }
}

// ---------------------------------------------------------------------------------------------
// Import.

export function isReport(x: any): x is Report {
  return !!x && x.schema === REPORT_SCHEMA && typeof x.id === "string" && x.settings && typeof x.settings.depth === "number" && Array.isArray(x.phases);
}

/** Parse a JSON report or an HTML report produced by `reportHtml` (embedded JSON block). */
export function parseReportFile(text: string, fileName: string): Report {
  let data: unknown;
  const trimmed = text.trimStart();
  if (trimmed.startsWith("{")) {
    data = JSON.parse(trimmed);
  } else {
    const m = /<script type="application\/json" id="voter-stark-report">([\s\S]*?)<\/script>/.exec(text);
    if (!m) throw new Error("no embedded report found (expected a voter_stark JSON or HTML report)");
    data = JSON.parse(m[1]);
  }
  if (!isReport(data)) throw new Error(`not a ${REPORT_SCHEMA} report`);
  return { ...data, source: "imported", fileName };
}

// ---------------------------------------------------------------------------------------------
// Comparison rows (shared by the History card, the HTML report and the Excel sheet).

export type CompareRow = { metric: string; values: (string | number | null)[] };

export function compareRows(reports: Report[]): CompareRow[] {
  const par = (r: Report) => r.phases.find((p) => p.name === "Parallel" || p.name === "Ballots") ?? r.phases[r.phases.length - 1];
  const base = (r: Report) => r.benchmark?.find((b) => b.workers === 1) ?? r.phases.find((p) => p.name === "Baseline");
  const row = (metric: string, f: (r: Report) => string | number | null | undefined): CompareRow => ({ metric, values: reports.map((r) => f(r) ?? null) });
  return [
    row("Date", (r) => r.createdAt.replace("T", " ").slice(0, 19)),
    row("Source", (r) => (r.source === "imported" ? `imported (${r.fileName ?? "file"})` : "this browser")),
    row("Outcome", (r) => r.outcome),
    row("Tree depth", (r) => r.settings.depth),
    row("Voters", (r) => r.settings.voters),
    row("Workers", (r) => r.settings.workers),
    row("1-worker wall (ms)", (r) => round(base(r)?.wallMs)),
    row("Proving wall (ms)", (r) => round(par(r)?.wallMs)),
    row("Avg prove (ms)", (r) => round(par(r)?.prove?.avg)),
    row("Median prove (ms)", (r) => round(par(r) ? phaseMetrics(par(r)!).prove?.median : undefined)),
    row("Sum of prove times (ms)", (r) => round(par(r) ? phaseMetrics(par(r)!).workMs : undefined)),
    row("Workers busy (%)", (r) => round(par(r) ? (phaseMetrics(par(r)!).busy ?? NaN) * 100 : undefined)),
    row("Avg verify (ms)", (r) => round(par(r)?.verify?.avg, 1)),
    row("Proofs / s", (r) => round(par(r)?.proofsPerSec, 2)),
    row("Ballot proof (KiB)", (r) => round(par(r)?.avgProofKiB, 1)),
    row("Aggregate (ms)", (r) => round(r.aggregation?.aggregateMs)),
    row("Aggregator build", (r) => (r.aggregation?.simd ?? r.aggregatorBuild ? simdLabel(r.aggregation?.simd ?? r.aggregatorBuild) : undefined)),
    row("Derive key (ms)", (r) => round(r.aggregation?.deriveMs)),
    row("Median group prove (ms)", (r) => round(r.aggregation ? aggMetricsOf(r.aggregation).groups?.median : undefined)),
    row("Median merge (ms)", (r) => round(r.aggregation ? aggMetricsOf(r.aggregation).merges?.median : undefined)),
    row("Server job total (ms)", (r) => round(r.aggregation?.totalMs ?? undefined)),
    row("Stopped by thermal guard (ms)", (r) => round(r.aggregation?.stoppedMs)),
    row("Hottest CPU (°C)", (r) => (r.aggregation?.tempSeries?.length ? Math.round(Math.max(...r.aggregation.tempSeries.map((p) => p.max))) : undefined)),
    row("Aggregate proof (KiB)", (r) => round(r.aggregation?.proofBytes != null ? r.aggregation.proofBytes / 1024 : undefined, 1)),
    row("Aggregator peak RAM (GiB)", (r) => round(r.aggregation?.peakRssKb != null ? r.aggregation.peakRssKb / 1024 / 1024 : undefined, 2)),
    row("Aggregate verify", (r) => r.aggregation?.verify),
    row("Attacks rejected", (r) => (r.attacks?.length ? `${r.attacks.filter((a) => a.rejected).length}/${r.attacks.length}` : null)),
    row("Receipts ok", (r) => (r.receipts ? `${r.receipts.passed}/${r.receipts.rows.length}` : null)),
    row("Server CPU", (r) => r.server?.cpuModel),
    row("Server RAM (GiB)", (r) => round(r.server ? r.server.totalMemBytes / 1024 ** 3 : undefined, 1)),
    row("Device notes", (r) => r.deviceNotes),
  ];
}

function round(x: number | undefined | null, digits = 0): number | null {
  if (x == null || !Number.isFinite(x)) return null;
  const f = 10 ** digits;
  return Math.round(x * f) / f;
}

/**
 * Metrics of a phase, always recomputed from its rows: the stored `metrics` are for readers of the
 * JSON, and older reports have none or an older shape.
 */
export function phaseMetrics(p: PhaseReport): ProvingMetrics {
  return provingMetrics(p.ballots, p.wallMs, p.workers);
}

export function aggMetricsOf(a: NonNullable<Report["aggregation"]>): AggMetrics {
  return aggMetrics(a.groupRows ?? [], a.mergeRows ?? [], a.stages ?? []);
}

export function reportFileName(r: Report, ext: string) {
  return `voter-stark-report-d${r.settings.depth}-${stamp(Date.parse(r.createdAt))}.${ext}`;
}

export function reportJson(r: Report): string {
  return JSON.stringify(r, null, 2);
}

// ---------------------------------------------------------------------------------------------
// HTML report: one self-contained file, inline CSS and SVG; a tiny script folds/opens the sections
// (everything works without it) and the inert JSON allows re-import.

const esc = (s: unknown) =>
  String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);

function barChart(values: { label: string; value: number }[], unit: string, color: string): string {
  if (!values.length) return "";
  const w = 640;
  const barH = 14;
  const gap = 4;
  const left = 70;
  const max = Math.max(...values.map((v) => v.value), 1);
  const h = values.length * (barH + gap) + 4;
  const bars = values
    .map((v, i) => {
      const y = i * (barH + gap);
      const bw = Math.max(1, ((w - left - 80) * v.value) / max);
      return `<text x="${left - 6}" y="${y + barH - 3}" text-anchor="end">${esc(v.label)}</text><rect x="${left}" y="${y}" width="${bw.toFixed(1)}" height="${barH}" rx="2" fill="${color}"/><text x="${(left + bw + 6).toFixed(1)}" y="${y + barH - 3}">${esc(v.value.toFixed(v.value < 10 ? 1 : 0))} ${esc(unit)}</text>`;
    })
    .join("");
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" width="100%" role="img">${bars}</svg>`;
}

function kv(rows: [string, unknown][]): string {
  return `<table class="kv">${rows.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</table>`;
}

/** Cells are escaped text, or `{ html }` for markup built here. */
function table(head: string[], rows: unknown[][]): string {
  const cell = (c: unknown) => (c && typeof c === "object" && "html" in c ? String((c as { html: string }).html) : esc(c));
  return `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${cell(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
}

// ---- Distributions -----------------------------------------------------------------------

/** "avg 0.89 s · median 0.88 s · p90 … · max … · min … · sd 41 ms (5 %)". */
function distLine(d: Dist | null, fmt: (x: number) => string = fmtMs): string {
  if (!d) return "–";
  if (d.n === 1) return fmt(d.avg);
  return `avg ${fmt(d.avg)} · median ${fmt(d.median)} · p90 ${fmt(d.p90)} · p99 ${fmt(d.p99)} · max ${fmt(d.max)} · min ${fmt(d.min)} · sd ${fmt(d.sd)} (${(d.cv * 100).toFixed(0)} %)`;
}

const HIST_COLOR = SERIES_LIGHT[0];
/** A merge-circuit "build" shorter than this was a cache hit. */
const CACHED_MS = 50;

/** Rounded top corners only (data end), square on the baseline. */
function barPath(x: number, y: number, w: number, h: number): string {
  const r = Math.min(4, w / 2, h);
  return `M${x},${y + h}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + h}Z`;
}

/**
 * Histogram as static SVG: one hue, 2 px gaps, a `<title>` per bar as tooltip, median and p99 as
 * dashed lines; the bins as a folded table under it (values for screen readers and print).
 */
function histogramHtml(title: string, b: Bin[], d: Dist | null, what: string, fmt: (x: number) => string = fmtMs): string {
  if (!b.length || !d || d.n < MIN_HISTOGRAM) return "";
  // Nearly identical values: a histogram would only show noise, so say how tight they are.
  if (d.cv < 0.03) return `<h3>${esc(title)}</h3><p class="sub">All ${d.n} ${esc(what)} took between ${esc(fmt(d.min))} and ${esc(fmt(d.max))} (spread ${(d.cv * 100).toFixed(1)} % of the average): too even for a histogram.</p>`;
  const width = b[0].to - b[0].from;
  const tick = (v: number) => (width < 100 && v >= 1000 ? `${(v / 1000).toFixed(width < 10 ? 3 : 2)} s` : fmt(v));
  const W = 680, H = 190, x0 = 44, x1 = W - 10, y0 = 18, y1 = H - 34;
  const lo = b[0].from, hi = b[b.length - 1].to;
  const span = hi - lo || 1;
  const maxC = Math.max(...b.map((x) => x.count));
  const X = (v: number) => x0 + ((v - lo) / span) * (x1 - x0);
  const Y = (c: number) => y1 - (c / maxC) * (y1 - y0);
  const bw = (x1 - x0) / b.length;
  const yStep = maxC <= 5 ? 1 : Math.ceil(maxC / 4 / (maxC > 50 ? 10 : 1)) * (maxC > 50 ? 10 : 1);
  const grid: string[] = [];
  for (let c = 0; c <= maxC; c += yStep) grid.push(`<line x1="${x0}" x2="${x1}" y1="${Y(c).toFixed(1)}" y2="${Y(c).toFixed(1)}" stroke="#e5e7eb"/><text x="${x0 - 6}" y="${(Y(c) + 4).toFixed(1)}" text-anchor="end">${c}</text>`);
  const every = Math.max(1, Math.ceil(b.length / 7));
  const xt = b.map((x, i) => (i % every === 0 && b.length - i > every / 2 ? `<text x="${X(x.from).toFixed(1)}" y="${y1 + 15}" text-anchor="middle">${esc(tick(x.from))}</text>` : "")).join("") +
    `<text x="${X(hi).toFixed(1)}" y="${y1 + 15}" text-anchor="end">${esc(tick(hi))}</text>`;
  const bars = b
    .map((x, i) => {
      if (!x.count) return "";
      const h = y1 - Y(x.count);
      return `<path d="${barPath(x0 + i * bw + 1, Y(x.count), Math.max(1, bw - 2), h)}" fill="${HIST_COLOR}"><title>${esc(`${tick(x.from)}–${tick(x.to)}: ${x.count} ${what}`)}</title></path>`;
    })
    .join("");
  // Labels go right of their line, or left of it near the right edge, so they are never cut off.
  const ref = (v: number, label: string, dy: number) => {
    const right = X(v) < x1 - 110;
    return `<line x1="${X(v).toFixed(1)}" x2="${X(v).toFixed(1)}" y1="${y0 - 4}" y2="${y1}" stroke="#374151" stroke-dasharray="4 3"/><text x="${(X(v) + (right ? 4 : -4)).toFixed(1)}" y="${y0 + dy}" text-anchor="${right ? "start" : "end"}" fill="#111827">${esc(label)}</text>`;
  };
  const refs = ref(d.median, `median ${fmt(d.median)}`, 0) + (d.p99 > d.median ? ref(d.p99, `p99 ${fmt(d.p99)}`, 12) : "");
  return `<h3>${esc(title)}</h3><svg class="chart" viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px" role="img" aria-label="${esc(title)}">${grid.join("")}${bars}${refs}${xt}<text x="${x0}" y="${H - 2}">${esc(what)} per range</text></svg>` +
    `<details class="small"><summary>Histogram as a table (${b.length} ranges)</summary>${table(["From", "To", what[0].toUpperCase() + what.slice(1)], b.map((x) => [tick(x.from), tick(x.to), x.count]))}</details>`;
}

/** Average prove time over the run (finish order), one line, no legend (single series). */
function trendHtml(t: Trend | null): string {
  if (!t || t.points.length < 3) return "";
  const W = 680, H = 150, x0 = 52, x1 = W - 10, y0 = 10, y1 = H - 30;
  const t1 = t.points[t.points.length - 1].at || 1;
  const vs = t.points.map((p) => p.avg);
  const lo = Math.min(...vs) * 0.95, hi = Math.max(...vs) * 1.05;
  const X = (at: number) => x0 + (at / t1) * (x1 - x0);
  const Y = (v: number) => y1 - ((v - lo) / (hi - lo || 1)) * (y1 - y0);
  const d = t.points.map((p, i) => `${i ? "L" : "M"}${X(p.at).toFixed(1)},${Y(p.avg).toFixed(1)}`).join("");
  const ticks = [lo, (lo + hi) / 2, hi].map((v) => `<line x1="${x0}" x2="${x1}" y1="${Y(v).toFixed(1)}" y2="${Y(v).toFixed(1)}" stroke="#e5e7eb"/><text x="${x0 - 6}" y="${(Y(v) + 4).toFixed(1)}" text-anchor="end">${esc(fmtMs(v))}</text>`).join("");
  const xt = [0, 0.25, 0.5, 0.75, 1].map((f) => `<text x="${X(f * t1).toFixed(1)}" y="${y1 + 15}" text-anchor="${f === 0 ? "start" : f === 1 ? "end" : "middle"}">${esc(f === 0 ? "0 s" : fmtMs(f * t1))}</text>`).join("");
  const dots = t.points.map((p) => `<circle cx="${X(p.at).toFixed(1)}" cy="${Y(p.avg).toFixed(1)}" r="5" fill="transparent"><title>${esc(`after ${fmtMs(p.at)}: avg ${fmtMs(p.avg)}`)}</title></circle>`).join("");
  return `<h3>Prove time over the run</h3><svg class="chart" viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px" role="img" aria-label="Average prove time over the run">${ticks}<path d="${d}" fill="none" stroke="${HIST_COLOR}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>${dots}${xt}<text x="${x0}" y="${H - 2}">time since proving started</text></svg>`;
}

/** Where the job's time went: one stacked bar plus a table that doubles as its legend. */
function stageBarHtml(m: AggMetrics, stoppedMs?: number): string {
  const parts = m.parts;
  const total = parts.reduce((a, p) => a + p.ms, 0);
  if (!parts.length || total <= 0) return "";
  const W = 680, H = 26;
  let x = 0;
  const segs = parts
    .map((p, i) => {
      const w = (p.ms / total) * W;
      const seg = `<rect x="${(x + (i ? 1 : 0)).toFixed(1)}" y="0" width="${Math.max(0.5, w - (i ? 2 : 0)).toFixed(1)}" height="${H}" rx="3" fill="${SERIES_LIGHT[i % SERIES_LIGHT.length]}"><title>${esc(`${p.part}: ${fmtMs(p.ms)} (${((p.ms / total) * 100).toFixed(0)} %)`)}</title></rect>`;
      x += w;
      return seg;
    })
    .join("");
  const sw = (i: number) => `<span class="sw" style="background:${SERIES_LIGHT[i % SERIES_LIGHT.length]}"></span>`;
  return `<h3>Where the job's time went</h3><svg viewBox="0 0 ${W} ${H}" width="100%" style="max-width:${W}px" role="img" aria-label="Job time by part">${segs}</svg>${table(
    ["Part", "Time", "Share"],
    parts.map((p, i) => [{ html: `${sw(i)} ${esc(p.part)}` }, fmtMs(p.ms), `${((p.ms / total) * 100).toFixed(1)} %`]),
  )}${stoppedMs ? `<p class="sub">Of this, the thermal guard had the aggregator stopped for ${esc(fmtMs(stoppedMs))}.</p>` : ""}`;
}

// ---- Long lists and sections ---------------------------------------------------------------

/** Lists longer than this show a preview and fold the rest. */
const LONG_LIST = 20;

/**
 * A table that stays short: up to LONG_LIST rows as they are; above that a preview of telling
 * rows (`pick` returns row indices with a reason), then "Show all N rows". Print shows the
 * preview and a note instead of the whole table.
 */
function longTable(title: string, head: string[], rows: unknown[][], pick: () => { i: number; why: string }[]): string {
  if (rows.length <= LONG_LIST) return `<h3>${esc(title)}</h3>${table(head, rows)}`;
  const seen = new Set<number>();
  const preview = pick().filter((p) => p.i >= 0 && p.i < rows.length && !seen.has(p.i) && seen.add(p.i));
  const reasons = [...new Set(preview.map((p) => p.why))].join(", ");
  return `<h3>${esc(title)} (${rows.length.toLocaleString("en-US")})${reasons ? ` <span class="sub">· examples: ${esc(reasons)}</span>` : ""}</h3>${
    preview.length ? table(["", ...head], preview.map((p) => [p.why, ...rows[p.i]])) : ""
  }<details class="all"><summary>Show all ${rows.length.toLocaleString("en-US")} rows</summary>${table(head, rows)}</details><p class="print-only sub">All ${rows.length.toLocaleString("en-US")} rows are in the HTML and Excel report.</p>`;
}

/** Indices of the n largest and n smallest values, plus every failing row first. */
function telling(values: number[], failing: boolean[], n = 3, high = "slowest", low = "fastest"): { i: number; why: string }[] {
  const idx = values.map((_, i) => i).filter((i) => !failing[i]);
  const byVal = [...idx].sort((a, b) => values[b] - values[a]);
  return [
    ...failing.flatMap((f, i) => (f ? [{ i, why: "failed" }] : [])).slice(0, 10),
    ...byVal.slice(0, n).map((i) => ({ i, why: high })),
    ...byVal.slice(-n).reverse().map((i) => ({ i, why: low })),
  ];
}

const slug = (t: string) => t.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

/** A foldable report section (open by default); `hint` is shown next to the heading. */
function section(title: string, body: string, hint?: string): { id: string; title: string; html: string } {
  const id = slug(title);
  return { id, title, html: `<details class="sec" id="${id}" open><summary><h2>${esc(title)}${hint ? ` <span class="hint">· ${esc(hint)}</span>` : ""}</h2></summary>${body}</details>` };
}

/** The job's temperature every 10 s as a chart (package and hottest core), if it recorded any. */
function temperatureHtml(a: CpuRun): string {
  const s = a.tempSeries;
  if (!s || s.length < 2) return "";
  const refs = a.cpu?.thermalGuard && typeof a.cpu.lowerC === "number" ? [{ c: a.cpu.lowerC, label: `guard target ${a.cpu.lowerC} °C` }, { c: a.cpu.upperC, label: `guard stop ${a.cpu.upperC} °C` }] : [];
  return `<h3>CPU temperature during the job</h3>${thermalSvg(s.map((p) => p.at), [{ label: "Package", values: s.map((p) => p.pkg) }, { label: "Hottest core", values: s.map((p) => p.max) }], refs)}`;
}

/** "AVX-512 build (x86-64-v4)", "AVX2 build (x86-64-v3)", "generic build (no vector code)". */
export function buildText(simd: string): string {
  return simd === "avx512" ? "AVX-512 build (x86-64-v4)" : simd === "avx2" ? "AVX2 build (x86-64-v3)" : simd === "none" ? "generic build (x86-64, no vector code)" : `${simd} build`;
}

export function reportHtml(r: Report, compare: Report[] = []): string {
  const a = r.aggregation;
  const am = a ? aggMetricsOf(a) : null;
  const statusClass = r.outcome === "passed" ? "ok" : r.outcome === "failed" ? "bad" : "warn";
  const sections: ReturnType<typeof section>[] = [];
  const ballotsPhase = r.phases.find((p) => p.name === "Ballots" || p.name === "Parallel") ?? r.phases[r.phases.length - 1];
  const pm = ballotsPhase ? phaseMetrics(ballotsPhase) : null;

  sections.push(section("Summary", `${kv([
    ["Outcome", r.outcome],
    ["Aggregator build", r.aggregatorBuild ? buildText(r.aggregatorBuild) : undefined],
    ["Run", `${r.kind === "loaded" ? "loaded server job" : "full run"} · ${r.createdAt}`],
    ["Tree depth", `${r.settings.depth} (${r.settings.voters} voters)`],
    ["Browser workers", r.settings.workers],
    ["Ballot proving", pm && ballotsPhase ? provingSummary(pm, ballotsPhase) : undefined],
    ["Aggregation", a && am ? aggSummary(a, am) : undefined],
    ["Attacks", r.attacks?.length ? `${r.attacks.filter((x) => x.rejected).length}/${r.attacks.length} rejected` : undefined],
    ["Aggregate verify", a?.verify],
    ["Receipts", r.receipts ? `${r.receipts.passed}/${r.receipts.rows.length} ok` : undefined],
  ])}${r.errors.length ? `<div class="errors">${r.errors.map((e) => `<p>${esc(e)}</p>`).join("")}</div>` : ""}`));

  if (r.verdict?.length) {
    sections.push(section("Verdict", `<table>${r.verdict.map((v) => `<tr><td class="mark">${v.ok === null ? "–" : v.ok ? "✓" : "✗"}</td><td><b>${esc(v.label)}</b><br><span class="sub">${esc(v.meaning)}</span></td></tr>`).join("")}</table>`));
  }

  if (r.deviceNotes || r.server) {
    sections.push(section("Environment", `${r.deviceNotes ? `<h3>Device notes (user provided)</h3><p class="notes">${esc(r.deviceNotes)}</p>` : ""}${
      r.server
        ? `<h3>Aggregation server</h3>${kv([
            ["CPU", `${r.server.cpuModel} (${r.server.logicalCores} logical cores)`],
            ["RAM", `${fmtBytes(r.server.totalMemBytes)} total, ${fmtBytes(r.server.freeMemBytes)} free at report time`],
            ["OS", `${r.server.os} (${r.server.arch})`],
            ["Node", r.server.node],
            ["Aggregator built", r.server.aggregatorBuiltAt],
            ["Release", r.server.version ?? null],
            ["Git commit", r.server.gitCommit],
          ])}`
        : ""
    }`));
  }

  if (r.setup) {
    const leaves = r.setup.leaves;
    sections.push(section("Setup: Merkle tree and signed root", `${kv([
      ["Election id", r.setup.electionId],
      ["Tree depth / voters", `${r.settings.depth} / ${r.settings.voters}`],
      ["Merkle root", r.setup.root],
      ["ML-DSA-65 signature", `${r.setup.signatureBytes} bytes`],
      ["Registrar key fingerprint (SHA-256, published)", r.setup.registrarFingerprint ?? "–"],
      ["Setup time", fmtMs(r.setup.setupMs)],
    ])}${longTable(`Leaves H(secret)${r.settings.voters > leaves.length ? ` (first ${leaves.length.toLocaleString("en-US")} of ${r.settings.voters.toLocaleString("en-US")})` : ""}`, ["Voter", "Leaf"], leaves.map((l, i) => [i, l]), () => [
      ...[0, 1, 2].map((i) => ({ i, why: "first" })),
      ...[3, 2, 1].map((k) => ({ i: leaves.length - k, why: "last" })),
    ])}`));
  }

  sections.push(section("Pipeline", table(["Step", "Status", "Duration", "Error"], r.steps.map((s) => [s.step, s.status, fmtMs(s.durationMs), s.error ?? ""]))));

  for (const p of r.phases) {
    const m = phaseMetrics(p);
    const failing = p.ballots.map((b) => b.result !== "Ok(())");
    sections.push(section(`${p.name} proving (browser, wasm)`, `${kv([
      ["Ballots", `${m.accepted} accepted${m.notAccepted ? ` · ${m.notAccepted} not accepted` : ""}`],
      ["Workers", p.workers],
      ["Wall time", `${fmtMs(p.wallMs)} (${p.proofsPerSec.toFixed(2)} proofs/s)`],
      ["Sum of prove times", m.workMs ? `${fmtMs(m.workMs)}${p.workers > 1 ? `: CPU time over all workers; with ${p.workers} proving at once each proof is slower than on one worker alone` : ""}` : undefined],
      ["Workers busy", m.busy != null && p.workers > 1 ? `${(m.busy * 100).toFixed(0)} % of the wall time (${(m.inFlight ?? 0).toFixed(1)} proofs in flight on average)` : undefined],
      ["One device alone", oneDevice(r, p, m)],
      ["Prove time", distLine(m.prove)],
      ["Warm-up", m.warmup ? `first ballot of each worker avg ${fmtMs(m.warmup.firstAvgMs)}, the later ones avg ${fmtMs(m.warmup.restAvgMs)}` : undefined],
      ["Over the run", m.trend ? `first 10 % avg ${fmtMs(m.trend.first)} → last 10 % avg ${fmtMs(m.trend.last)} (${m.trend.change >= 0 ? "+" : ""}${(m.trend.change * 100).toFixed(0)} %)` : undefined],
      ["Verify time (ballot box)", distLine(m.verify)],
      ["Ballot proof size", m.kib ? `${m.kib.avg.toFixed(1)} KiB (min ${m.kib.min.toFixed(1)}, max ${m.kib.max.toFixed(1)})` : undefined],
      ["Election setup", fmtMs(p.setupMs)],
      ["Ballot-box tally", p.tally.map((n, c) => `c${c}=${n}`).join("  ")],
    ])}${
      p.ballots.length <= 32
        ? `<h3>Prove time per voter</h3>${barChart(p.ballots.map((b) => ({ label: `voter ${b.voter}`, value: b.proveMs })), "ms", HIST_COLOR)}`
        : histogramHtml("Prove time distribution", m.bins, m.prove, "ballots")
    }${trendHtml(m.trend)}${
      m.perWorker.length > 1 ? `<h3>Per worker</h3>${table(["Worker", "Ballots", "Avg prove"], m.perWorker.map((w) => [w.worker, w.ballots, fmtMs(w.avgMs)]))}` : ""
    }${p.attacks?.length ? `<h3>Attacks</h3>${table(["Attack", "Result"], p.attacks.map((x) => [x.attack, x.result]))}` : ""}${longTable(
      "All ballots",
      ["Voter", "Worker", "Vote", "Prove ms", "Verify ms", "KiB", "Result"],
      p.ballots.map((b) => [b.voter, b.worker, b.vote, b.proveMs.toFixed(0), b.verifyMs.toFixed(1), b.kib.toFixed(1), b.result]),
      () => telling(p.ballots.map((b) => b.proveMs), failing),
    )}`, m.accepted ? `${m.accepted} in ${fmtMs(p.wallMs)}` : undefined));
  }

  if (r.benchmark?.length) {
    sections.push(section("Benchmark: 1 vs N workers (throwaway elections)", table(["Run", "Workers", "Ballots", "Wall", "Proofs/s", "Avg prove", "Avg verify"], r.benchmark.map((b) => [b.label, b.workers, b.ballots, fmtMs(b.wallMs), b.proofsPerSec.toFixed(2), fmtMs(b.proveAvgMs), fmtMs(b.verifyAvgMs)]))));
  }

  if (a && am) {
    const groups = a.groupRows ?? [];
    const merges = a.mergeRows ?? [];
    const timedMerges = merges.filter((x) => !x.carried && x.proveMs != null);
    sections.push(section("Recursive aggregation (native, server)", `${kv([
      ["Job", `${a.jobId} (${a.status})`],
      ["Ballots aggregated", `${a.ballotCount ?? r.settings.turnout ?? r.settings.voters} → ${a.groups && a.groups > 1 ? `${a.groups} groups of ${a.groupSize}${a.mergeLevels ? ` → merged in ${a.mergeLevels} level(s) into 1 proof` : " (not merged)"}` : "1 proof"}`],
      ["Group prove time", am.groups ? `${distLine(am.groups)}${am.groupsResumed ? ` · ${am.groupsResumed} taken from checkpoints` : ""}` : undefined],
      ["Groups at once", a.parallel != null && groups.length > 1 ? `${a.parallel}${am.groupsInFlight != null && a.parallel > 1 ? ` (on average ${am.groupsInFlight.toFixed(2)} were being proven: ${fmtMs(am.groups?.sum)} of group prove time in ${fmtMs(am.parts.find((x) => x.part === "prove groups")?.ms)})` : ""}` : undefined],
      ["Merge", a.mergeMs != null ? `${fmtMs(a.mergeMs)} in all; merge tree verify → ${a.mergeVerify}` : undefined],
      ["Merge prove time", am.merges ? `${distLine(am.merges)} (${am.merges.n} merges)` : undefined],
      ["Merge circuit builds", am.mergeBuildMs ? `${fmtMs(am.mergeBuildMs)} (once per pair of child shapes, then cached)` : undefined],
      ["Peak RAM per stage", a.ram ? Object.entries(a.ram).filter(([, v]) => v).map(([k, v]) => `${k.replace(/Kb$/, "")} ${fmtBytes((v as number) * 1024)}`).join(", ") : undefined],
      ["Aggregate", a.aggregateMs != null ? fmtMs(a.aggregateMs) : undefined],
      ["Aggregator build", a.simd ? buildText(a.simd) : undefined],
      ["Derive verifier key", a.deriveMs != null ? fmtMs(a.deriveMs) : undefined],
      ["Verify", a.verifyMs != null ? `${fmtMs(a.verifyMs)} → ${a.verify}` : undefined],
      ["Server job total", a.totalMs != null ? fmtMs(a.totalMs) : undefined],
      ["CPU protection", cpuProtectionText(a)],
      ["Aggregate proof size", a.proofBytes != null ? fmtBytes(a.proofBytes) : undefined],
      ["Aggregator peak RAM", a.peakRssKb != null ? fmtBytes(a.peakRssKb * 1024) : undefined],
      ["Election id", a.electionId],
      ["Eligibility root", a.eligibilityRoot],
      ["Receipt commitment", a.receiptRoot],
      ["Proof file", a.proofFile],
      ["Ballot files", a.ballotDir],
    ])}${stageBarHtml(am, a.stoppedMs)}${histogramHtml("Group prove time distribution", am.groupBins, am.groups, "groups")}${
      groups.length > 1
        ? longTable("Groups", ["Group", "Ballots", "Prove", "Proof", "From checkpoint"], groups.map((g) => [g.index, g.ballots, g.resumed ? "–" : fmtMs(g.proveMs), fmtBytes(g.proofBytes), g.resumed ? "yes" : ""]), () =>
            telling(groups.map((g) => (g.resumed ? -1 : g.proveMs)), groups.map(() => false), 3).filter((x) => !groups[x.i].resumed),
          )
        : ""
    }${histogramHtml("Merge prove time distribution", am.mergeBins, am.merges, "merges")}${
      am.levels.length && timedMerges.length
        ? `<h3>Merge levels</h3>${table(["Level", "Merges", "Carried up", "Prove sum", "Avg", "Max", "Circuit build", "Proof size"], am.levels.map((l) => [l.level, l.merges, l.carried, fmtMs(l.sumMs), fmtMs(l.avgMs), fmtMs(l.maxMs), l.buildMs >= CACHED_MS ? fmtMs(l.buildMs) : "cached", fmtBytes(l.proofBytes)]))}`
        : ""
    }${
      timedMerges.length > 1
        ? longTable("Merges", ["Level", "Node", "Prove", "Verify", "Circuit build", "Proof"], merges.map((x) => [x.level, x.index, x.carried ? "carried up" : fmtMs(x.proveMs), x.carried ? "–" : fmtMs(x.verifyMs), x.carried ? "–" : (x.buildMs ?? 0) >= CACHED_MS ? fmtMs(x.buildMs) : "cached", fmtBytes(x.proofBytes)]), () =>
            telling(merges.map((x) => (x.carried ? -1 : x.proveMs ?? -1)), merges.map(() => false), 3).filter((x) => !merges[x.i].carried),
          )
        : ""
    }${temperatureHtml(a)}${
      a.stages.length
        ? longTable("Server stages", ["Stage", "Start (s)", "Duration (s)"], a.stages.map((s) => [s.stage, s.startS.toFixed(1), s.durationS != null ? s.durationS.toFixed(1) : "–"]), () =>
            [{ i: 0, why: "first" }, ...telling(a.stages.map((s) => s.durationS ?? -1), a.stages.map(() => false), 5, "longest", "").filter((x) => x.why === "longest"), { i: a.stages.length - 1, why: "last" }],
          )
        : ""
    }${
      a.tally ? `<h3>Tally (in proof vs ballot box)</h3>${table(["Candidate", "Aggregate proof", "Ballot box"], a.tally.map((n, c) => [`c${c}`, n, a.ballotBoxTally[c] ?? "–"]))}${barChart(a.tally.map((n, c) => ({ label: `c${c}`, value: n })), "votes", "#10b981")}` : ""
    }`, a.totalMs != null ? fmtMs(a.totalMs) : a.status));
  }

  if (r.receipts) {
    const rows = r.receipts.rows;
    const checks = dist(rows.filter((x) => x.ok != null).map((x) => x.ms));
    sections.push(section("Per-voter receipt checks (browser, wasm)", `<p>${r.receipts.passed}/${rows.length} voters found their own (nullifier, vote) under the receipt root.${r.receipts.tamperRejected != null ? ` Tampered vote with a valid path: ${r.receipts.tamperRejected ? "rejected ✓" : "NOT rejected ✗"}.` : ""}</p>${kv([["Check time", distLine(checks)]])}${longTable(
      "All receipts",
      ["Voter", "Vote", "Check ms", "In aggregate"],
      rows.map((x) => [x.voter, x.vote, x.ms.toFixed(2), x.ok == null ? "not checked" : x.ok ? "✓" : "✗"]),
      () => telling(rows.map((x) => x.ms), rows.map((x) => x.ok === false)),
    )}`, `${r.receipts.passed}/${rows.length} ok`));
  }

  if (r.suite?.tests.length) {
    const st = r.suite.tests;
    const pass = st.filter((t) => t.status === "pass").length;
    const na = st.filter((t) => t.status === "skipped").length;
    sections.push(section("Security tests", `<p>${pass}/${st.length - na} checks passed (attack rejected) on a ${r.suite.source === "run" ? "Run-test" : "fresh test"} election${r.suite.depth ? ` of depth ${r.suite.depth}` : ""}${na ? `; ${na} not applicable to this election (N/A)` : ""}${r.suite.build ? `; server jobs on the ${esc(buildText(r.suite.build))}` : ""}.${st.some((t) => t.status === "fail") ? ' <b class="badtext">FAIL means the attack was accepted: a security bug.</b>' : ""}</p>${table(["Test", "We try", "Why it matters", "Expected", "Result", "Technical detail"], st.map((t) => [t.title + (t.variant ? ` (${t.variant})` : ""), t.what, t.why, t.expected, t.status === "pass" ? "PASS ✓ rejected" : t.status === "fail" ? "FAIL ✗ accepted" : t.status === "skipped" ? "N/A (not applicable)" : "ERROR (not run)", t.detail]))}`, `${pass}/${st.length - na} passed`));
  }

  if (r.sweep?.length) {
    sections.push(section("Group-size sweep", `${table(["Depth", "Group size", "Build", "Proving (browser)", "Aggregate", "Derive key", "Verify", "Whole job", "Proof size", "Peak RAM", "Verified"], r.sweep.map((x) => [x.depth, x.voters, x.simd ? simdLabel(x.simd) : "–", fmtMs(x.proveWallMs), fmtMs(x.aggregateMs), fmtMs(x.deriveMs), fmtMs(x.verifyMs), fmtMs(x.jobMs), fmtBytes(x.proofBytes), x.peakRssKb ? fmtBytes(x.peakRssKb * 1024) : "–", x.verify]))}${barChart(r.sweep.map((x) => ({ label: `${x.voters} voters`, value: x.aggregateMs / 1000 })), "s aggregation", "#1d4ed8")}`));
  }

  if (r.attacks?.length) {
    const rej = r.attacks.filter((x) => x.rejected).length;
    sections.push(section("Attacks (opt-in tampering)", `<p>${rej}/${r.attacks.length} attacks rejected.${rej < r.attacks.length ? ' <b class="badtext">Rows marked ACCEPTED are vulnerabilities.</b>' : ""}</p>${table(["Stage", "Attack", "Expected", "Verdict", "Actual result"], r.attacks.map((x) => [x.stage, x.attack, x.expected, x.rejected == null ? "not finished" : x.rejected ? "rejected ✓" : "ACCEPTED ✗", x.result]))}`));
  }

  if (compare.length > 1) {
    const rows = compareRows(compare);
    sections.push(section("Comparison", table(["Metric", ...compare.map((_, i) => `#${i + 1}`)], rows.map((x) => [x.metric, ...x.values.map((v) => v ?? "–")]))));
  }

  sections.push(section("Glossary", `<table class="kv">${Object.values(GLOSSARY).map((g) => `<tr><th>${esc(g.term)}</th><td>${esc(g.def)}</td></tr>`).join("")}</table>`));

  if (r.log?.length) {
    const log = r.log;
    const errs = log.filter((l) => / (ERROR|WARN) /.test(l)).slice(-20);
    const tail = log.slice(-10).filter((l) => !errs.includes(l));
    sections.push(section("Log", `${errs.length ? `<h3>Errors and warnings (${errs.length}${errs.length === 20 ? ", the last 20" : ""})</h3><pre>${esc(errs.join("\n"))}</pre>` : ""}<h3>Last lines</h3><pre>${esc(tail.join("\n"))}</pre><details class="all"><summary>Show all ${log.length.toLocaleString("en-US")} lines</summary><pre>${esc(log.join("\n"))}</pre></details><p class="print-only sub">All ${log.length.toLocaleString("en-US")} log lines are in the HTML and Excel report.</p>`, `${log.length.toLocaleString("en-US")} lines`));
  }

  const toc = `<nav class="toc">${sections.map((x) => `<a href="#${x.id}">${esc(x.title.replace(/ \(.*\)$/, "").replace(/:.*$/, ""))}</a>`).join(" · ")} <button type="button" data-fold="close">Fold all</button><button type="button" data-fold="open">Open all</button></nav>`;

  // Embedded data for re-import; "<" is escaped so the JSON cannot close the script element.
  const data = JSON.stringify(r).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>voter_stark test report · depth ${r.settings.depth} · ${esc(r.createdAt.slice(0, 10))}</title>
<style>
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#111827;background:#fff;max-width:960px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:24px 0 8px;border-bottom:1px solid #e5e7eb;padding-bottom:4px}h3{font-size:14px;margin:16px 0 6px;color:#374151}
.sub{color:#6b7280}.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px;text-transform:uppercase}
.ok{background:#d1fae5;color:#065f46}.bad{background:#fee2e2;color:#991b1b}.warn{background:#fef3c7;color:#92400e}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-variant-numeric:tabular-nums}th,td{border:1px solid #e5e7eb;padding:4px 8px;text-align:left;vertical-align:top}thead th{background:#f9fafb}
table.kv th{width:220px;background:#f9fafb;font-weight:500}td{word-break:break-word}
.chart{font:11px ui-monospace,monospace;fill:#374151;max-width:100%}.notes{white-space:pre-wrap;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;padding:8px}
.errors p,.badtext{color:#991b1b;margin:4px 0}td.mark{width:24px;text-align:center;font-weight:700}pre{white-space:pre-wrap;font:12px/1.4 ui-monospace,monospace;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px}
details summary{cursor:pointer;color:#2563eb;margin:6px 0}
details.sec>summary{list-style:none;color:inherit;margin:0}details.sec>summary::-webkit-details-marker{display:none}
details.sec>summary h2::before{content:"▾ ";color:#6b7280}details.sec:not([open])>summary h2::before{content:"▸ "}
.hint{font-weight:400;font-size:13px;color:#6b7280}
.toc{margin:12px 0 0;font-size:13px;line-height:1.9}.toc a{color:#2563eb;text-decoration:none}.toc button{margin-left:8px;font:inherit;font-size:12px;padding:1px 8px;border:1px solid #d1d5db;border-radius:4px;background:#f9fafb;cursor:pointer}
.sw{display:inline-block;width:12px;height:12px;border-radius:2px;vertical-align:-1px;margin-right:4px}
.print-only{display:none}
@media print{body{padding:0}.toc button{display:none}details.all,details.small{display:none}.print-only{display:block}details.sec>summary h2::before{content:""}section,details.sec{break-inside:auto}pre{background:#fff;color:#111;border:1px solid #ccc}}
</style></head><body>
<h1>voter_stark test report <span class="badge ${statusClass}">${esc(r.outcome)}</span></h1>
<div class="sub">Plonky3 Poseidon2/BabyBear STARK ballots proven in the browser (wasm) · ${r.settings.voters} → 1 recursive aggregation on the server · generated ${esc(new Date().toISOString())}</div>
${toc}
${sections.map((x) => x.html).join("\n")}
<script>
document.addEventListener("click", function (e) { var b = e.target.closest && e.target.closest("[data-fold]"); if (!b) return; var open = b.getAttribute("data-fold") === "open"; document.querySelectorAll("details.sec").forEach(function (d) { d.open = open; }); });
window.addEventListener("beforeprint", function () { document.querySelectorAll("details.sec").forEach(function (d) { d.open = true; }); });
</script>
<script type="application/json" id="voter-stark-report">${data}</script>
</body></html>`;
}

/** "1,024 in 6m 10s on 8 workers · total work 19m 2s · median 0.89 s". */
export function provingSummary(m: ProvingMetrics, p: PhaseReport): string {
  return `${m.accepted.toLocaleString("en-US")} in ${fmtMs(p.wallMs)} on ${p.workers} worker${p.workers === 1 ? "" : "s"}${m.prove ? ` · median ${fmtMs(m.prove.median)} per proof · p99 ${fmtMs(m.prove.p99)}` : ""}`;
}

/**
 * What one worker alone would need, only from a measured 1-worker benchmark in the same report
 * (sums of prove times under parallel load overstate it).
 */
function oneDevice(r: Report, p: PhaseReport, m: ProvingMetrics): string | undefined {
  const one = r.benchmark?.find((b) => b.workers === 1 && b.proveAvgMs > 0);
  if (!one || p.workers <= 1 || !m.accepted || !p.wallMs) return undefined;
  const est = one.proveAvgMs * m.accepted;
  return `≈ ${fmtMs(est)} (${m.accepted} × ${fmtMs(one.proveAvgMs)}, the 1-worker average from the benchmark); ${p.workers} workers took ${fmtMs(p.wallMs)}, ${(est / p.wallMs).toFixed(1)}× faster`;
}

/** "32 groups (median 52 s) · 31 merges (median 11 s) · job 27m 3s". */
export function aggSummary(a: NonNullable<Report["aggregation"]>, m: AggMetrics): string {
  const parts = [
    a.groups ? `${a.groups} group${a.groups === 1 ? "" : "s"}${m.groups && m.groups.n > 1 ? ` (median ${fmtMs(m.groups.median)})` : m.groups ? ` (${fmtMs(m.groups.median)})` : ""}` : null,
    m.merges ? `${m.merges.n} merge${m.merges.n === 1 ? "" : "s"}${m.merges.n > 1 ? ` (median ${fmtMs(m.merges.median)})` : ` (${fmtMs(m.merges.median)})`}` : null,
    a.totalMs != null ? `job ${fmtMs(a.totalMs)}` : null,
  ];
  return parts.filter(Boolean).join(" · ");
}

export function download(fileName: string, data: BlobPart, mime: string) {
  const url = URL.createObjectURL(new Blob([data], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
