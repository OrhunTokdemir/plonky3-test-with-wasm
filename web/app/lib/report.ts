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

import { thermalSvg } from "./thermalChart";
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
  ballots: { voter: number; worker: number; vote: number; proveMs: number; verifyMs: number; kib: number; result: string }[];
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
        ballots: rows, tally: b.tally,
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
          }
        : {}),
    };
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
    row("Avg verify (ms)", (r) => round(par(r)?.verify?.avg, 1)),
    row("Proofs / s", (r) => round(par(r)?.proofsPerSec, 2)),
    row("Ballot proof (KiB)", (r) => round(par(r)?.avgProofKiB, 1)),
    row("Aggregate (ms)", (r) => round(r.aggregation?.aggregateMs)),
    row("Aggregator build", (r) => (r.aggregation?.simd ?? r.aggregatorBuild ? simdLabel(r.aggregation?.simd ?? r.aggregatorBuild) : undefined)),
    row("Derive key (ms)", (r) => round(r.aggregation?.deriveMs)),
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

export function reportFileName(r: Report, ext: string) {
  return `voter-stark-report-d${r.settings.depth}-${stamp(Date.parse(r.createdAt))}.${ext}`;
}

export function reportJson(r: Report): string {
  return JSON.stringify(r, null, 2);
}

// ---------------------------------------------------------------------------------------------
// HTML report: one self-contained file, inline CSS and SVG, no scripts besides the inert JSON.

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

function table(head: string[], rows: unknown[][]): string {
  return `<table><thead><tr>${head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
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
  const statusClass = r.outcome === "passed" ? "ok" : r.outcome === "failed" ? "bad" : "warn";
  const sections: string[] = [];

  sections.push(`<section><h2>Summary</h2>${kv([
    ["Outcome", r.outcome],
    ["Aggregator build", r.aggregatorBuild ? buildText(r.aggregatorBuild) : undefined],
    ["Run", `${r.kind === "loaded" ? "loaded server job" : "full run"} · ${r.createdAt}`],
    ["Tree depth", `${r.settings.depth} (${r.settings.voters} voters)`],
    ["Browser workers", r.settings.workers],
    ["Attacks", r.attacks?.length ? `${r.attacks.filter((x) => x.rejected).length}/${r.attacks.length} rejected` : undefined],
    ["Aggregate verify", a?.verify],
    ["Receipts", r.receipts ? `${r.receipts.passed}/${r.receipts.rows.length} ok` : undefined],
  ])}${r.errors.length ? `<div class="errors">${r.errors.map((e) => `<p>${esc(e)}</p>`).join("")}</div>` : ""}</section>`);

  if (r.verdict?.length) {
    sections.push(`<section><h2>Verdict</h2><table>${r.verdict.map((v) => `<tr><td class="mark">${v.ok === null ? "–" : v.ok ? "✓" : "✗"}</td><td><b>${esc(v.label)}</b><br><span class="sub">${esc(v.meaning)}</span></td></tr>`).join("")}</table></section>`);
  }

  if (r.deviceNotes || r.server) {
    sections.push(`<section><h2>Environment</h2>${r.deviceNotes ? `<h3>Device notes (user provided)</h3><p class="notes">${esc(r.deviceNotes)}</p>` : ""}${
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
    }</section>`);
  }

  if (r.setup) {
    sections.push(`<section><h2>Setup: Merkle tree and signed root</h2>${kv([
      ["Election id", r.setup.electionId],
      ["Tree depth / voters", `${r.settings.depth} / ${r.settings.voters}`],
      ["Merkle root", r.setup.root],
      ["ML-DSA-65 signature", `${r.setup.signatureBytes} bytes`],
      ["Registrar key fingerprint (SHA-256, published)", r.setup.registrarFingerprint ?? "–"],
      ["Setup time", fmtMs(r.setup.setupMs)],
    ])}<details><summary>Leaves H(secret)</summary>${table(["Voter", "Leaf"], r.setup.leaves.map((l, i) => [i, l]))}</details></section>`);
  }

  sections.push(`<section><h2>Pipeline</h2>${table(["Step", "Status", "Duration", "Error"], r.steps.map((s) => [s.step, s.status, fmtMs(s.durationMs), s.error ?? ""]))}</section>`);

  for (const p of r.phases) {
    sections.push(`<section><h2>${esc(p.name)} proving (browser, wasm)</h2>${kv([
      ["Workers", p.workers],
      ["Ballots", p.ballots.length],
      ["Wall time", `${fmtMs(p.wallMs)} (${p.proofsPerSec.toFixed(2)} proofs/s)`],
      ["Prove", p.prove ? `avg ${fmtMs(p.prove.avg)} · min ${fmtMs(p.prove.min)} · max ${fmtMs(p.prove.max)}` : undefined],
      ["Verify", p.verify ? `avg ${fmtMs(p.verify.avg)} · min ${fmtMs(p.verify.min)} · max ${fmtMs(p.verify.max)}` : undefined],
      ["Ballot proof size", p.avgProofKiB != null ? `${p.avgProofKiB.toFixed(1)} KiB` : undefined],
      ["Election setup", fmtMs(p.setupMs)],
      ["Ballot-box tally", p.tally.map((n, c) => `c${c}=${n}`).join("  ")],
    ])}<h3>Prove time per voter</h3>${barChart(p.ballots.map((b) => ({ label: `voter ${b.voter}`, value: b.proveMs })), "ms", "#3b82f6")}${
      p.attacks?.length ? `<h3>Attacks</h3>${table(["Attack", "Result"], p.attacks.map((x) => [x.attack, x.result]))}` : ""
    }<details><summary>All ballots</summary>${table(["Voter", "Worker", "Vote", "Prove ms", "Verify ms", "KiB", "Result"], p.ballots.map((b) => [b.voter, b.worker, b.vote, b.proveMs.toFixed(0), b.verifyMs.toFixed(1), b.kib.toFixed(1), b.result]))}</details></section>`);
  }

  if (r.benchmark?.length) {
    sections.push(`<section><h2>Benchmark: 1 vs N workers (throwaway elections)</h2>${table(["Run", "Workers", "Ballots", "Wall", "Proofs/s", "Avg prove", "Avg verify"], r.benchmark.map((b) => [b.label, b.workers, b.ballots, fmtMs(b.wallMs), b.proofsPerSec.toFixed(2), fmtMs(b.proveAvgMs), fmtMs(b.verifyAvgMs)]))}</section>`);
  }

  if (a) {
    sections.push(`<section><h2>Recursive aggregation (native, server)</h2>${kv([
      ["Job", `${a.jobId} (${a.status})`],
      ["Ballots aggregated", `${a.ballotCount ?? r.settings.turnout ?? r.settings.voters} → ${a.groups && a.groups > 1 ? `${a.groups} groups of ${a.groupSize}${a.mergeLevels ? ` → merged in ${a.mergeLevels} level(s) into 1 proof` : " (not merged)"}` : "1 proof"}`],
      ["Merge", a.mergeMs != null ? `${fmtMs(a.mergeMs)}; merge tree verify → ${a.mergeVerify}` : undefined],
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
    ])}${temperatureHtml(a)}${a.stages.length ? `<h3>Server stages</h3>${table(["Stage", "Start (s)", "Duration (s)"], a.stages.map((s) => [s.stage, s.startS.toFixed(1), s.durationS != null ? s.durationS.toFixed(1) : "–"]))}` : ""}${
      a.tally ? `<h3>Tally (in proof vs ballot box)</h3>${table(["Candidate", "Aggregate proof", "Ballot box"], a.tally.map((n, c) => [`c${c}`, n, a.ballotBoxTally[c] ?? "–"]))}${barChart(a.tally.map((n, c) => ({ label: `c${c}`, value: n })), "votes", "#10b981")}` : ""
    }</section>`);
  }

  if (r.receipts) {
    sections.push(`<section><h2>Per-voter receipt checks (browser, wasm)</h2><p>${r.receipts.passed}/${r.receipts.rows.length} voters found their own (nullifier, vote) under the receipt root.${r.receipts.tamperRejected != null ? ` Tampered vote with a valid path: ${r.receipts.tamperRejected ? "rejected ✓" : "NOT rejected ✗"}.` : ""}</p><details><summary>All receipts</summary>${table(["Voter", "Vote", "Check ms", "In aggregate"], r.receipts.rows.map((x) => [x.voter, x.vote, x.ms.toFixed(2), x.ok == null ? "not checked" : x.ok ? "✓" : "✗"]))}</details></section>`);
  }

  if (r.suite?.tests.length) {
    const st = r.suite.tests;
    const pass = st.filter((t) => t.status === "pass").length;
    const na = st.filter((t) => t.status === "skipped").length;
    sections.push(`<section><h2>Security tests</h2><p>${pass}/${st.length - na} checks passed (attack rejected) on a ${r.suite.source === "run" ? "Run-test" : "fresh test"} election${r.suite.depth ? ` of depth ${r.suite.depth}` : ""}${na ? `; ${na} not applicable to this election (N/A)` : ""}${r.suite.build ? `; server jobs on the ${esc(buildText(r.suite.build))}` : ""}.${st.some((t) => t.status === "fail") ? ' <b class="badtext">FAIL means the attack was accepted: a security bug.</b>' : ""}</p>${table(["Test", "We try", "Why it matters", "Expected", "Result", "Technical detail"], st.map((t) => [t.title + (t.variant ? ` (${t.variant})` : ""), t.what, t.why, t.expected, t.status === "pass" ? "PASS ✓ rejected" : t.status === "fail" ? "FAIL ✗ accepted" : t.status === "skipped" ? "N/A (not applicable)" : "ERROR (not run)", t.detail]))}</section>`);
  }

  if (r.sweep?.length) {
    sections.push(`<section><h2>Group-size sweep</h2>${table(["Depth", "Group size", "Build", "Proving (browser)", "Aggregate", "Derive key", "Verify", "Whole job", "Proof size", "Peak RAM", "Verified"], r.sweep.map((x) => [x.depth, x.voters, x.simd ? simdLabel(x.simd) : "–", fmtMs(x.proveWallMs), fmtMs(x.aggregateMs), fmtMs(x.deriveMs), fmtMs(x.verifyMs), fmtMs(x.jobMs), fmtBytes(x.proofBytes), x.peakRssKb ? fmtBytes(x.peakRssKb * 1024) : "–", x.verify]))}${barChart(r.sweep.map((x) => ({ label: `${x.voters} voters`, value: x.aggregateMs / 1000 })), "s aggregation", "#1d4ed8")}</section>`);
  }

  if (r.attacks?.length) {
    const rej = r.attacks.filter((x) => x.rejected).length;
    sections.push(`<section><h2>Attacks (opt-in tampering)</h2><p>${rej}/${r.attacks.length} attacks rejected.${rej < r.attacks.length ? ' <b class="badtext">Rows marked ACCEPTED are vulnerabilities.</b>' : ""}</p>${table(["Stage", "Attack", "Expected", "Verdict", "Actual result"], r.attacks.map((x) => [x.stage, x.attack, x.expected, x.rejected == null ? "not finished" : x.rejected ? "rejected ✓" : "ACCEPTED ✗", x.result]))}</section>`);
  }

  if (compare.length > 1) {
    const rows = compareRows(compare);
    sections.push(`<section><h2>Comparison</h2>${table(["Metric", ...compare.map((_, i) => `#${i + 1}`)], rows.map((x) => [x.metric, ...x.values.map((v) => v ?? "–")]))}</section>`);
  }

  sections.push(`<section><h2>Glossary</h2><table class="kv">${Object.values(GLOSSARY).map((g) => `<tr><th>${esc(g.term)}</th><td>${esc(g.def)}</td></tr>`).join("")}</table></section>`);

  if (r.log?.length) sections.push(`<section><h2>Log</h2><details><summary>${r.log.length} lines</summary><pre>${esc(r.log.join("\n"))}</pre></details></section>`);

  // Embedded data for re-import; "<" is escaped so the JSON cannot close the script element.
  const data = JSON.stringify(r).replace(/</g, "\\u003c");
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>voter_stark test report · depth ${r.settings.depth} · ${esc(r.createdAt.slice(0, 10))}</title>
<style>
body{font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#111827;background:#fff;max-width:960px;margin:0 auto;padding:24px 16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 8px;border-bottom:1px solid #e5e7eb;padding-bottom:4px}h3{font-size:14px;margin:16px 0 6px;color:#374151}
.sub{color:#6b7280}.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-weight:600;font-size:12px;text-transform:uppercase}
.ok{background:#d1fae5;color:#065f46}.bad{background:#fee2e2;color:#991b1b}.warn{background:#fef3c7;color:#92400e}
table{border-collapse:collapse;width:100%;margin:6px 0 10px;font-variant-numeric:tabular-nums}th,td{border:1px solid #e5e7eb;padding:4px 8px;text-align:left;vertical-align:top}thead th{background:#f9fafb}
table.kv th{width:220px;background:#f9fafb;font-weight:500}td{word-break:break-word}
.chart{font:11px ui-monospace,monospace;fill:#374151;max-width:100%}.notes{white-space:pre-wrap;background:#f9fafb;border:1px solid #e5e7eb;border-radius:6px;padding:8px}
.errors p,.badtext{color:#991b1b;margin:4px 0}td.mark{width:24px;text-align:center;font-weight:700}pre{white-space:pre-wrap;font:12px/1.4 ui-monospace,monospace;background:#0f172a;color:#e2e8f0;padding:12px;border-radius:6px}
details summary{cursor:pointer;color:#2563eb;margin:6px 0}
@media print{body{padding:0}details{display:block}details>summary{display:none}details[open] pre,details pre{max-height:none}section{break-inside:avoid-page}pre{background:#fff;color:#111;border:1px solid #ccc}}
</style></head><body>
<h1>voter_stark test report <span class="badge ${statusClass}">${esc(r.outcome)}</span></h1>
<div class="sub">Plonky3 Poseidon2/BabyBear STARK ballots proven in the browser (wasm) · ${r.settings.voters} → 1 recursive aggregation on the server · generated ${esc(new Date().toISOString())}</div>
${sections.join("\n")}
<script type="application/json" id="voter-stark-report">${data}</script>
</body></html>`;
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
