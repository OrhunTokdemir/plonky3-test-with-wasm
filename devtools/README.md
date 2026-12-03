# devtools: developer panel

A local web page for the project's tasks. Start it from the repository root:

```bash
node devtools/panel.mjs          # http://127.0.0.1:4100   (DEVTOOLS_PORT=4101 for another port)
cargo xtask panel                # the same
node devtools/panel.mjs --self-test
```

It needs Node.js 20 or newer and has no npm dependencies. It works on Linux, Windows and macOS.

## How it works

- `panel.mjs` is a small `node:http` server. `index.html` is the whole page: HTML, CSS and
  script in one file.
- The panel has no list of commands of its own. It reads every task from
  `cargo xtask list --json`. Each task has an id, tab, title, description, time estimate,
  arguments and the commands it runs.
- When you change an argument, the page asks `cargo xtask plan <task> <args>` for the commands.
  So **Details shows exactly what Run will execute.**
- Run starts `cargo xtask <task> <args>`, one task at a time.
  - Output streams to the console through Server-Sent Events (`/api/stream`).
  - It is also written to `devtools/logs/<time>_<task>.log`. The newest 50 logs are kept, and
    the folder is git-ignored.
  - The last result of each task is in `devtools/logs/last-results.json`.
- **■ Stop** ends the task and every process it started. On Unix the task runs in its own
  process group, which receives SIGTERM, then SIGKILL after 5 s. On Windows the panel runs
  `taskkill /T /F`. Ctrl+C on the panel also stops a running task.

## Adding a task

Add a `Task` to `TASKS` in `xtask/src/tasks.rs` with its tab, title, description, arguments and
a `steps` function. `cargo xtask help`, `plan`, `list --json` and the panel all pick it up. The
panel needs no change. Argument kinds:

| Kind | Panel input | Checked by both the panel and xtask |
|---|---|---|
| `Int { min, max }` | number | in range |
| `Version`, `Tag` | text | `1.2.3[-pre]`, `v1.2.3[-pre]` |
| `Choice(&[..])` | list | one of the choices |
| `Result` | list of `proofs/results/*` | an existing result folder |
| `Dist` | list of `dist/*.tar.gz|zip` | an existing archive |
| `Flag` | checkbox | `--name` switch |

## Security

The panel starts processes on this machine, so:
- It listens on `127.0.0.1` only.
- It answers only requests whose `Host` is `127.0.0.1:<port>` or `localhost:<port>`. This
  stops DNS rebinding.
- It accepts a POST only with `Content-Type: application/json`, and only from its own `Origin`
  when one is sent. This stops cross-site requests.
- It runs only tasks from `cargo xtask list --json`. The panel checks every argument against
  the task's schema, xtask checks it again, and the process starts without a shell.
- It never runs git. The Release tab only shows the git commands, for copying.

`--self-test` checks these guards and runs `release-check` once with a matching tag and once
with a wrong one. CI runs it on every push.
