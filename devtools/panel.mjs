#!/usr/bin/env node
// Developer panel: a local web page for the project's tasks (build, test, CLI, release, GitHub).
//
//   node devtools/panel.mjs              → http://127.0.0.1:4100   (DEVTOOLS_PORT=… for another port)
//   node devtools/panel.mjs --self-test  checks the server's guards and exits (CI runs this)
//
// The panel knows no commands of its own: every task, its arguments and the exact commands it runs
// come from `cargo xtask list --json` / `cargo xtask plan …`, and a run is `cargo xtask <task> …`.
// Only tasks from that list can run, one at a time; git commands are only shown, never run.
// No dependencies: Node ≥ 20 on Linux, Windows or macOS.
//
// Security: this server starts processes, so it listens on 127.0.0.1 only, answers only requests
// whose Host is 127.0.0.1/localhost:<port> (DNS rebinding), and accepts POSTs only as JSON from its
// own origin (CSRF).

import { execFile, spawn } from "node:child_process";
import { createWriteStream, existsSync, readFileSync } from "node:fs";
import { mkdir, readdir, readFile, rm, writeFile } from "node:fs/promises";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const LOG_DIR = path.join(HERE, "logs");
const KEEP_LOGS = 50;
const KEEP_LINES = 5000;
const IS_WIN = process.platform === "win32";
const SELF_TEST = process.argv.includes("--self-test");

// ---------------------------------------------------------------- xtask

/** Runs `cargo xtask <args>` and returns stdout (for list / plan, not for tasks). */
function xtask(args, timeout = 600_000) {
  return new Promise((resolve, reject) => {
    execFile("cargo", ["xtask", ...args], { cwd: ROOT, timeout, maxBuffer: 16 << 20, windowsHide: true }, (err, stdout, stderr) => {
      if (err) reject(new Error((stderr || err.message).trim().split("\n").slice(-3).join("\n")));
      else resolve(stdout);
    });
  });
}

let taskList = null;
async function tasks(refresh = false) {
  if (!taskList || refresh) taskList = JSON.parse(await xtask(["list", "--json"]));
  return taskList;
}

async function choices() {
  const list = async (dir, keep) =>
    (await readdir(path.join(ROOT, dir), { withFileTypes: true }).catch(() => []))
      .filter(keep)
      .map((e) => `${dir}/${e.name}`)
      .sort()
      .reverse();
  const results = await list("proofs/results", (e) => e.isDirectory() && existsSync(path.join(ROOT, "proofs/results", e.name, "election.json")));
  const dist = await list("dist", (e) => e.isFile() && /\.(tar\.gz|zip)$/.test(e.name));
  const cargo = await readFile(path.join(ROOT, "Cargo.toml"), "utf8").catch(() => "");
  const version = /^version = "([^"]+)"/m.exec(cargo)?.[1] ?? null;
  return { results, dist, version, gh: await ghState() };
}

let ghCache = { at: 0, state: null };
/** "ready" | "logged-out" | "missing", cached for a minute. */
function ghState() {
  if (Date.now() - ghCache.at < 60_000 && ghCache.state) return Promise.resolve(ghCache.state);
  return new Promise((resolve) => {
    execFile("gh", ["auth", "status"], { timeout: 10_000, windowsHide: true }, (err) => {
      const state = !err ? "ready" : err.code === "ENOENT" ? "missing" : "logged-out";
      ghCache = { at: Date.now(), state };
      resolve(state);
    });
  });
}

const VERSION_RE = /^\d{1,9}\.\d{1,9}\.\d{1,9}(-[A-Za-z0-9.]{1,32})?$/;

/** Validates `args` against the task's argument schema and returns the `cargo xtask` argv. */
async function argvFor(id, args) {
  const list = await tasks();
  const task = list.tasks.find((t) => t.id === id);
  if (!task) throw new HttpError(400, `unknown task "${id}"`);
  if (args == null || typeof args !== "object" || Array.isArray(args)) throw new HttpError(400, "args must be an object");
  const known = new Set(task.args.map((a) => a.name));
  for (const k of Object.keys(args)) if (!known.has(k)) throw new HttpError(400, `${id} has no argument "${k}"`);
  const ch = task.args.some((a) => a.kind === "result" || a.kind === "dist") ? await choices() : null;
  const pos = [];
  const flags = [];
  for (const a of task.args) {
    let v = args[a.name];
    if (v === "" || v === null || v === false) v = undefined;
    if (v === undefined) {
      if (a.default != null || a.optional) continue;
      throw new HttpError(400, `${id} needs ${a.name} (${a.help})`);
    }
    const s = String(v);
    const bad = (why) => {
      throw new HttpError(400, `${a.name}: ${why}`);
    };
    switch (a.kind) {
      case "int":
        if (!/^-?\d+$/.test(s) || +s < a.min || +s > a.max) bad(`an integer in ${a.min}..${a.max}`);
        break;
      case "version":
        if (!VERSION_RE.test(s)) bad("like 1.2.3 or 1.2.3-rc.1");
        break;
      case "tag":
        if (!s.startsWith("v") || !VERSION_RE.test(s.slice(1))) bad("like v1.2.3");
        break;
      case "choice":
        if (!a.choices.includes(s)) bad(`one of ${a.choices.join(", ")}`);
        break;
      case "result":
        if (!ch.results.includes(s)) bad("pick a folder of proofs/results/");
        break;
      case "dist":
        if (!ch.dist.includes(s)) bad("pick an archive of dist/");
        break;
      case "flag":
        if (v !== true) bad("true or absent");
        break;
      default:
        bad(`unknown kind ${a.kind}`);
    }
    if (a.flag) flags.push(...(a.kind === "flag" ? [`--${a.flag}`] : [`--${a.flag}`, s]));
    else pos.push(s);
  }
  return [...id.split(" "), ...pos, ...flags];
}

// ---------------------------------------------------------------- the one running task

/** Current or last run: { id, argv, status: running|passed|failed|stopped, startedAt, endedAt?, code?, pid?, log } */
let run = null;
let lines = [];
const clients = new Set();
let results = {};
const RESULTS_FILE = path.join(LOG_DIR, "last-results.json");

function broadcast(event, data) {
  const msg = `event: ${event}\ndata: ${JSON.stringify(data)}\n\n`;
  for (const res of clients) res.write(msg);
}

function publicRun() {
  return run && { id: run.id, argv: run.argv, status: run.status, startedAt: run.startedAt, endedAt: run.endedAt, code: run.code, pid: run.pid, log: run.log };
}

function stamp(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}${p(d.getSeconds())}`;
}

async function pruneLogs() {
  const logs = (await readdir(LOG_DIR).catch(() => [])).filter((f) => f.endsWith(".log")).sort();
  for (const f of logs.slice(0, Math.max(0, logs.length - KEEP_LOGS))) await rm(path.join(LOG_DIR, f), { force: true });
}

async function startRun(id, argv) {
  if (run?.status === "running") throw new HttpError(409, `"${run.id}" is still running; stop it first`);
  await mkdir(LOG_DIR, { recursive: true });
  const log = `${stamp()}_${id.replace(/\W+/g, "-")}.log`;
  const file = createWriteStream(path.join(LOG_DIR, log));
  // Own process group on Unix, so Stop reaches cargo and everything it started.
  const child = spawn("cargo", ["xtask", ...argv], { cwd: ROOT, detached: !IS_WIN, windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
  run = { id, argv, status: "running", startedAt: Date.now(), pid: child.pid, log, child };
  lines = [];
  const header = `$ cargo xtask ${argv.join(" ")}`;
  file.write(`${header}\n`);
  lines.push(header);
  broadcast("state", publicRun());
  broadcast("line", header);
  let partial = { out: "", err: "" };
  const onData = (which) => (buf) => {
    const text = partial[which] + buf.toString("utf8");
    const parts = text.split(/\r?\n/);
    partial[which] = parts.pop();
    for (const l of parts) emit(l);
  };
  const emit = (l) => {
    file.write(`${l}\n`);
    lines.push(l);
    if (lines.length > KEEP_LINES) lines.splice(0, lines.length - KEEP_LINES);
    broadcast("line", l);
  };
  child.stdout.on("data", onData("out"));
  child.stderr.on("data", onData("err"));
  child.on("error", (e) => emit(`panel: could not start cargo: ${e.message}`));
  child.on("close", async (code, signal) => {
    for (const w of ["out", "err"]) if (partial[w]) emit(partial[w]);
    const stopped = run.stopRequested;
    run.status = stopped ? "stopped" : code === 0 ? "passed" : "failed";
    run.code = code ?? signal;
    run.endedAt = Date.now();
    delete run.child;
    clearTimeout(run.killTimer);
    const end = `panel: ${run.status} after ${((run.endedAt - run.startedAt) / 1000).toFixed(1)} s${code != null ? ` (exit code ${code})` : ` (${signal})`} · log devtools/logs/${log}`;
    emit(end);
    file.end();
    results[id] = { status: run.status, at: run.endedAt, ms: run.endedAt - run.startedAt };
    await writeFile(RESULTS_FILE, JSON.stringify(results, null, 1)).catch(() => {});
    broadcast("state", publicRun());
    broadcast("results", results);
    await pruneLogs();
  });
  return publicRun();
}

/** Stops the running task and every process it started. */
function stopRun() {
  if (run?.status !== "running" || !run.child) return false;
  run.stopRequested = true;
  const pid = run.child.pid;
  if (IS_WIN) {
    execFile("taskkill", ["/T", "/F", "/PID", String(pid)], { windowsHide: true }, () => {});
  } else {
    try {
      process.kill(-pid, "SIGTERM");
    } catch {}
    run.killTimer = setTimeout(() => {
      try {
        process.kill(-pid, "SIGKILL");
      } catch {}
    }, 5000);
  }
  broadcast("line", "panel: stopping (the task and every process it started)…");
  return true;
}

// ---------------------------------------------------------------- HTTP

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function send(res, status, body, type = "application/json; charset=utf-8") {
  res.writeHead(status, { "content-type": type, "cache-control": "no-store", "x-content-type-options": "nosniff", "x-frame-options": "DENY" });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
}

async function readJson(req) {
  let size = 0;
  const chunks = [];
  for await (const c of req) {
    size += c.length;
    if (size > 64 * 1024) throw new HttpError(413, "request too large");
    chunks.push(c);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
  } catch {
    throw new HttpError(400, "invalid JSON");
  }
}

function makeServer(port) {
  const allowedHosts = new Set([`127.0.0.1:${port}`, `localhost:${port}`]);
  const allowedOrigins = new Set([...allowedHosts].map((h) => `http://${h}`));
  return http.createServer(async (req, res) => {
    try {
      if (!allowedHosts.has(req.headers.host ?? "")) throw new HttpError(403, "forbidden host");
      const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
      if (req.method === "POST") {
        const origin = req.headers.origin;
        if (origin !== undefined && !allowedOrigins.has(origin)) throw new HttpError(403, "forbidden origin");
        if (!(req.headers["content-type"] ?? "").startsWith("application/json")) throw new HttpError(403, "JSON only");
      }
      const route = `${req.method} ${url.pathname}`;
      switch (route) {
        case "GET /":
          return send(res, 200, readFileSync(path.join(HERE, "index.html"), "utf8"), "text/html; charset=utf-8");
        case "GET /api/tasks":
          return send(res, 200, await tasks(url.searchParams.has("refresh")));
        case "GET /api/choices":
          return send(res, 200, await choices());
        case "GET /api/state":
          return send(res, 200, { run: publicRun(), results, lines: lines.slice(-200) });
        case "POST /api/plan": {
          const { id, args } = await readJson(req);
          const argv = await argvFor(id, args ?? {});
          return send(res, 200, JSON.parse(await xtask(["plan", ...argv], 60_000)));
        }
        case "POST /api/run": {
          const { id, args } = await readJson(req);
          return send(res, 200, await startRun(id, await argvFor(id, args ?? {})));
        }
        case "POST /api/stop":
          await readJson(req);
          return send(res, 200, { stopping: stopRun() });
        case "GET /api/stream": {
          res.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-store", connection: "keep-alive" });
          res.write(`event: hello\ndata: ${JSON.stringify({ run: publicRun(), results, lines })}\n\n`);
          clients.add(res);
          const ping = setInterval(() => res.write(": ping\n\n"), 15_000);
          req.on("close", () => {
            clearInterval(ping);
            clients.delete(res);
          });
          return;
        }
        default:
          throw new HttpError(404, "not found");
      }
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (!res.headersSent) send(res, status, { ok: false, error: e.message });
    }
  });
}

function shutdown() {
  if (stopRun()) setTimeout(() => process.exit(0), 1500);
  else process.exit(0);
}

// ---------------------------------------------------------------- self-test

async function selfTest() {
  const server = makeServer(0);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  // Re-create with the real port so the Host check matches.
  server.close();
  const real = makeServer(port);
  await new Promise((r) => real.listen(port, "127.0.0.1", r));
  const base = `http://127.0.0.1:${port}`;
  const req = (method, p, { body, headers = {} } = {}) =>
    new Promise((resolve, reject) => {
      const r = http.request(`${base}${p}`, { method, headers: { ...(body ? { "content-type": "application/json", origin: base } : {}), ...headers } }, (res) => {
        let d = "";
        res.on("data", (c) => (d += c));
        res.on("end", () => resolve({ status: res.statusCode, body: d }));
      });
      r.on("error", reject);
      if (body) r.write(JSON.stringify(body));
      r.end();
    });
  let failed = 0;
  const check = (name, ok, detail = "") => {
    console.log(`${ok ? "ok  " : "FAIL"}  ${name}${ok || !detail ? "" : `: ${detail}`}`);
    if (!ok) failed++;
  };
  const waitDone = async () => {
    for (let i = 0; i < 600; i++) {
      const s = JSON.parse((await req("GET", "/api/state")).body);
      if (s.run && s.run.status !== "running") return s.run.status;
      await new Promise((r) => setTimeout(r, 200));
    }
    return "timeout";
  };

  const t = await req("GET", "/api/tasks");
  const list = t.status === 200 ? JSON.parse(t.body) : null;
  const fast = list?.tasks.find((x) => x.id === "test fast");
  check("task list from cargo xtask list --json", !!fast && fast.steps.length > 0 && list.tabs.length === 5, t.body.slice(0, 200));
  check("page served", (await req("GET", "/")).status === 200);
  check("foreign Host header → 403", (await req("GET", "/api/tasks", { headers: { host: "evil.example" } })).status === 403);
  check("foreign Origin on POST → 403", (await req("POST", "/api/run", { body: { id: "gh-status" }, headers: { origin: "http://evil.example" } })).status === 403);
  check(
    "POST that is not JSON → 403",
    (await req("POST", "/api/stop", { headers: { "content-type": "text/plain", origin: base } })).status === 403,
  );
  check("unknown task → 400", (await req("POST", "/api/run", { body: { id: "rm -rf", args: {} } })).status === 400);
  check("argument out of range → 400", (await req("POST", "/api/run", { body: { id: "demo", args: { depth: 99 } } })).status === 400);
  check("argument that is not in the schema → 400", (await req("POST", "/api/run", { body: { id: "demo", args: { evil: "x" } } })).status === 400);
  check("path outside proofs/results → 400", (await req("POST", "/api/run", { body: { id: "verify", args: { result: "../../etc" } } })).status === 400);
  const plan = await req("POST", "/api/plan", { body: { id: "demo", args: { depth: 4 } } });
  check("plan shows the command a run would execute", plan.status === 200 && JSON.parse(plan.body).steps[0].commands[0].includes("-- 4"), plan.body);

  const { version } = JSON.parse((await req("GET", "/api/choices")).body);
  const ok = await req("POST", "/api/run", { body: { id: "release-check", args: { tag: `v${version}` } } });
  check("run release-check (matching tag) starts", ok.status === 200, ok.body);
  check("… and passes", (await waitDone()) === "passed");
  const bad = await req("POST", "/api/run", { body: { id: "release-check", args: { tag: "v999.0.0" } } });
  check("run release-check (wrong tag) starts", bad.status === 200, bad.body);
  check("… and fails", (await waitDone()) === "failed");

  real.close();
  console.log(failed ? `self-test: ${failed} FAILED` : "self-test: all checks passed");
  process.exit(failed ? 1 : 0);
}

// ---------------------------------------------------------------- main

try {
  results = JSON.parse(readFileSync(RESULTS_FILE, "utf8"));
} catch {}

if (SELF_TEST) {
  await selfTest();
} else {
  const port = Number(process.env.DEVTOOLS_PORT ?? 4100);
  const server = makeServer(port);
  server.on("error", (e) => {
    console.error(e.code === "EADDRINUSE" ? `port ${port} is in use (another panel?); try DEVTOOLS_PORT=4101` : e.message);
    process.exit(1);
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`devtools panel: http://127.0.0.1:${port}   (Ctrl+C stops it and any task it runs)`);
    tasks().catch((e) => console.error(`cargo xtask list --json failed: ${e.message}`));
  });
  for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(sig, shutdown);
}
