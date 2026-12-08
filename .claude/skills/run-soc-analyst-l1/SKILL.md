---
name: run-soc-analyst-l1
description: Run, start, smoke-test, screenshot and drive the SOC analyst agent (soc.py - dashboard + overnight watcher + MCP server, Wazuh integration). Use when asked to launch the app, check the dashboard UI, call the MCP server, test the Wazuh alert endpoint, or verify a change works in the running app.
---

The app is one process tree started by `python3 soc.py`: a Flask dashboard
(:5001), the overnight watcher (child process `python -m soc.ops.watcher`) and
the MCP server over streamable HTTP (:8765/mcp). Drive it with
`.claude/skills/run-soc-analyst-l1/driver.mjs`: it launches the stack with mock
LLM + mock SIEM, hits the HTTP API, the Wazuh push endpoint and MCP JSON-RPC,
runs real UI flows in headless Chromium, takes screenshots, and stops it with
Ctrl+C semantics. All paths are relative to the repo root.

## Prerequisites

Python 3.11+ and Node with Playwright. In the Claude cloud container both are
already there (Playwright is global, under `NODE_PATH`); nothing to `apt-get`.

```bash
pip install -r requirements.txt -r requirements-mcp.txt
```

No `.env` is needed for the driver: it injects `LLM_PROVIDER=mock`,
`SIEM_PROVIDER=mock`, `MOCK_MODE=true` and a Wazuh integration token.

## Run (agent path)

Full end-to-end check, exits 0/1 (~25 s):

```bash
node .claude/skills/run-soc-analyst-l1/driver.mjs smoke
```

It verifies: `/api/health`, `/api/providers`, watcher running per
`/api/agent`; `POST /api/wazuh/alert` → 202 with token, 401 with a wrong one;
MCP `initialize` + `tools/list` (49 tools) + `tools/call wazuh_connection_status`;
UI flows Watchlist (create table + entry, confirmed via API, then deleted) and
Rule builder (mock draft passes static validation); no browser console
errors; all ports free after shutdown. Screenshots → `/tmp/soc-shots/01-dashboard.png`,
`02-watchlist.png`, `03-rule-builder.png`, `04-watcher.png`. Log → `/tmp/soc-driver.log`.

Interactive use against a running stack:

```bash
node .claude/skills/run-soc-analyst-l1/driver.mjs up
node .claude/skills/run-soc-analyst-l1/driver.mjs shot settings approvals
node .claude/skills/run-soc-analyst-l1/driver.mjs mcp
node .claude/skills/run-soc-analyst-l1/driver.mjs mcp get_triage_results '{"limit":1}'
node .claude/skills/run-soc-analyst-l1/driver.mjs down
```

| command | what it does |
|---|---|
| `smoke` | launch → API/Wazuh/MCP/UI checks → screenshots → stop |
| `up` / `down` | start in background (pid in `/tmp/soc-driver.pid`) / SIGINT it and wait |
| `shot [view...]` | screenshot views (default: all 11) to `/tmp/soc-shots/<view>.png` |
| `mcp [tool] [json]` | no tool: list tools; else `tools/call` and print the text result |

Views: `dashboard investigate chat engineer rule-builder dashboard-builder watchlist approvals watcher audit settings`.
Ports override with `DASHBOARD_PORT` / `SOC_MCP_PORT` (driver defaults 5101 / 8865,
so it doesn't collide with a user's stack on 5001 / 8765). While `up`, plain
`curl http://127.0.0.1:5101/api/...` works too.

## Run (human path)

```bash
python3 soc.py               # dashboard + watcher + MCP; Ctrl+C stops all three
python3 soc.py --siem wazuh  # only flag; must be a platform configured in .env
```

An unconfigured platform is refused with exit 2:

```
error: --siem 'splunk' is not configured in .env.
       Configured platforms: mock
```

## Test

```bash
MOCK_MODE=true setsid -w timeout 900 python -m unittest discover -s tests -p "test_*.py"
```

1096 tests, ~20 s. `setsid -w` is required - see Gotchas.

## Gotchas

- **`MOCK_MODE=true` mocks only the SIEM, not the LLM.** With no `.env`,
  config defaults are `LLM_PROVIDER=anthropic` / `SIEM_PROVIDER=splunk`, and
  soc.py prints `watcher: not started - LLM_PROVIDER=anthropic needs
  ANTHROPIC_API_KEY`. Set `LLM_PROVIDER=mock` too (the driver does).
- **Mock providers are hidden in the UI.** `index.html` filters `platform ===
  "mock"` out of Settings, so "Run triage" can't be clicked with a mock SIEM
  (sidebar says "0 SIEM connections" even though `/api/providers` lists
  `env-mock`). Use `POST /api/providers/env-mock/triage` or the watcher instead.
- **Mock LLM chat answers `[]`.** `llm/mock_provider.py` only scripts triage,
  rule drafts and dashboard plans; Chat and AI-engineer replies are literally
  `[]`. Rule builder is the LLM-backed UI flow that works offline.
- **Investigate / most MCP tools need a real Wazuh.** They answer with
  "The Wazuh indexer isn't configured: set WAZUH_HOST" - that's correct
  behaviour, not a crash. `wazuh_connection_status`, `get_triage_results`,
  `list_proposals` work without it.
- **Charts are empty in the sandbox.** Chart.js and Google Fonts load from
  CDNs the egress proxy blocks (`ERR_TUNNEL_CONNECTION_FAILED` on
  cdnjs.cloudflare.com). The driver ignores that one console error.
- **The test suite writes into the real `data/`** (fake agents `w1`, `ghost`,
  `sq-rm--rf-tmp-reboot-id` with pid 4242, "A1 boom" failed verdicts,
  rules/audit logs). After running tests the dashboard shows "N alerts failed
  to get a verdict" and phantom watchers. That's leftover test data, not the
  app - inspect `data/` before blaming a change.
- **The driver also uses `data/`** (gitignored): watcher triage records and a
  Wazuh test alert accumulate there across runs.
- **Watcher re-triages the same 3 mock alerts every 30 s cycle** - the mock
  SIEM has no cursor. Expect `triage_log.jsonl` to grow while `up`.
- **Lookup entry inputs are hidden until a table is opened** - click
  `showLookupEntries('<name>')` before filling `#lookup-key`.
- **ESM can't `import 'playwright'` here**: Node ESM ignores `NODE_PATH`. The
  driver uses `createRequire`; copy that if you write another `.mjs`.
- **Stop via SIGINT to soc.py's pid only.** soc.py starts children in their own
  sessions and tears them down itself; never `pkill -f soc` (matches your own
  shell).

## Troubleshooting

- **`Cannot find package 'playwright' imported from .../driver.mjs`**: ESM
  import ignores `NODE_PATH`; use `createRequire(import.meta.url)('playwright')`.
- **Test run dies with Bash exit 144 / empty output**: a test signals its
  process group and kills your shell. Run under `setsid -w` (plain `setsid`
  returns immediately with an empty log).
- **`port 5101 already serving - run "down" first`**: a previous `up` is still
  running; `driver.mjs down` (or SIGINT the pid in `/tmp/soc-driver.pid`).
- **`waitForSelector button[onclick="runTriage('env-mock')"]` times out**: the
  mock-provider UI filter above.
