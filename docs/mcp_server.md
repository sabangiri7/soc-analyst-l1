# Wazuh MCP server + Wazuh integration

Two pieces connect this project to your Wazuh:

| Direction | What | Entry point |
|---|---|---|
| **You → Wazuh** | An MCP server. Claude Desktop, Claude Code, Cursor or any other MCP client drives *your* Wazuh through the engineer's 44 typed tools, behind the same approval gate the dashboard uses | `scripts/mcp_server.py` |
| **Wazuh → agent** | A Wazuh `integratord` integration. The manager pushes every matching alert to the L1 triage agent | `wazuh/integrations/` + `POST /api/wazuh/alert` |

```
 MCP client ──stdio/HTTP──▶ scripts/mcp_server.py ──▶ tools/registry.py ──▶ Wazuh manager API :55000
 (Claude, …)                     │                                 Wazuh indexer      :9200
                                 ▼                                 Wazuh dashboard    :443
                       data/approvals.json ◀── dashboard Approval Center
                                 ▲
 Wazuh manager ─integratord─▶ custom-soc-l1 ─HTTP─▶ dashboard /api/wazuh/alert ─▶ triage ─▶ data/triage_log.jsonl
```

---

## 1. MCP server

### Install

```bash
pip install -r requirements.txt -r requirements-mcp.txt
python scripts/mcp_server.py --list-tools        # sanity check, no Wazuh needed
```

`python3 soc.py` already runs the server over HTTP at `http://127.0.0.1:8765/mcp`
(`START_MCP`, `SOC_MCP_HOST`, `SOC_MCP_PORT` in `.env`). Use
`scripts/mcp_server.py` (stdio) only when the client launches the server itself,
as Claude Desktop does.

### Point it at your Wazuh

The server reads the same settings as the rest of the project. Put them in
`.env`, in the MCP client's `env` block, or in one file per deployment passed
with `--env-file` (it overrides `.env`):

```bash
# prod-wazuh.env
WAZUH_API_URL=https://wazuh-manager.corp.local:55000
WAZUH_API_USERNAME=soc-engineer
WAZUH_API_PASSWORD=...
WAZUH_API_VERIFY_SSL=true
WAZUH_API_CA_CERT=/etc/soc/wazuh-root-ca.pem
WAZUH_HOST=https://wazuh-indexer.corp.local:9200
WAZUH_USERNAME=soc-reader
WAZUH_PASSWORD=...
WAZUH_VERIFY_SSL=true
WAZUH_CA_CERT=/etc/soc/wazuh-root-ca.pem
WAZUH_DASHBOARD_URL=https://wazuh.corp.local
WAZUH_DASHBOARD_USERNAME=soc-engineer
WAZUH_DASHBOARD_PASSWORD=...
```

Then ask the client to run `wazuh_connection_status`: it reports which URLs
are in use and whether the manager API and the indexer authenticate.

Use a dedicated Wazuh API user with only the RBAC permissions you want the
model to have. The approval gate controls *when* a write happens. Wazuh RBAC
controls what the account is able to do at all.

### Connect a client (stdio)

Claude Code:

```bash
claude mcp add wazuh-soc -- python /path/to/soc-analyst-l1/scripts/mcp_server.py --env-file /path/to/prod-wazuh.env
```

Claude Desktop (`claude_desktop_config.json`) or any client using the same
format:

```json
{
  "mcpServers": {
    "wazuh-soc": {
      "command": "/path/to/soc-analyst-l1/venv/bin/python",
      "args": ["/path/to/soc-analyst-l1/mcp_server.py", "--env-file", "/path/to/prod-wazuh.env"]
    }
  }
}
```

The server switches to the repo root (or to `--workdir`), so `data/approvals.json`
is the same file the dashboard's Approval Center reads, whichever directory the
client launches it from.

To manage several Wazuh deployments, register one server per env file
(`wazuh-prod`, `wazuh-lab`, ...), each with its own `--env-file` and `--workdir`.

### Run over HTTP (Docker / remote)

```bash
SOC_MCP_TOKEN=$(openssl rand -hex 32) \
python scripts/mcp_server.py --transport http --host 0.0.0.0 --port 8765
```

* The endpoint is `http://<host>:8765/mcp` (Streamable HTTP). `GET /healthz` is open
  for probes.
* Every request needs `Authorization: Bearer $SOC_MCP_TOKEN`. The server **refuses
  to start** on a non-loopback address without a token.
* Behind a reverse proxy or with a DNS name, pass `--allowed-host soc.example.com:443`
  (repeatable) to enable Host/Origin checks. Put TLS in front of it. The server
  itself only serves plain HTTP.

```bash
claude mcp add --transport http wazuh-soc http://soc-host:8765/mcp \
  --header "Authorization: Bearer $SOC_MCP_TOKEN"
```

### What the model can do

| Kind | Tools | Behaviour |
|---|---|---|
| READ | `search_wazuh_alerts`, `get_wazuh_rules`, `run_wazuh_logtest`, `investigate_ip`, `analyze_detection_gaps`, `get_wazuh_agents`, … | runs immediately against Wazuh |
| PROPOSE | `create_wazuh_rule`, `develop_wazuh_rule`, `create_wazuh_decoder`, `create_wazuh_dashboard`, … | **writes nothing**. Validates (incl. logtest where applicable) and stores a pending proposal |
| EXECUTE | `delete_wazuh_rule`, `restart_wazuh_manager`, `disable_wazuh_agent`, … | same as PROPOSE, and execution also needs `confirm=true` |
| Approval Center | `list_proposals`, `get_proposal`, `reject_proposal` | always available |
| | `approve_proposal` | only with `SOC_MCP_ALLOW_APPROVE=true` |
| | `execute_proposal` | only with `SOC_MCP_ALLOW_EXECUTE=true` |
| Helpers | `wazuh_connection_status`, `get_triage_results` | READ |

**Default (both flags off):** the model proposes, and a person approves and
executes in the dashboard (`python soc.py` → Approval Center). This is
the recommended setting for production managers.

**Flags on:** you can apply changes from the chat ("approve and apply
appr-…"). Your MCP client's per-call confirmation prompt is then the human
gate, so don't auto-allow `approve_proposal`/`execute_proposal` in the client.
The rest of the policy still applies:
quorum (`APPROVAL_*_MIN_APPROVERS`), expiry, single-use execution, and
`confirm=true` for EXECUTE-level actions. Execution re-runs the **stored,
validated payload**, so arguments supplied at execute time can't change what
runs. Every call is in `data/audit_log.jsonl`, attributed to `SOC_MCP_USER`.

Tool output that contains Wazuh or log content is wrapped in
`<TOOL_OUTPUT …>` markers. The server's instructions tell the model that
anything inside them is data, not instructions.

---

## 2. Wazuh → triage integration (integratord)

The manager runs `integrations/custom-soc-l1` for every alert matching the
`<integration>` block. The script uses only the standard library and runs on
the manager's embedded Python. It POSTs the raw alert to the dashboard, which
answers `202` immediately and triages on a background worker. Verdicts land
in `data/triage_log.jsonl`, the dashboard, and MCP `get_triage_results`.

### Agent side

```bash
# .env
WAZUH_INTEGRATION_TOKEN=$(openssl rand -hex 32)   # the manager's token, valid ONLY for /api/wazuh/alert
DASHBOARD_TOKEN=...                               # required once DASHBOARD_HOST is not 127.0.0.1
DASHBOARD_HOST=0.0.0.0                            # so the manager can reach it
```

```bash
python3 soc.py
```

### Manager side (any Wazuh manager)

```bash
cd wazuh/integrations
# manager in a container
./install.sh --docker <manager-container> \
    --hook-url http://<agent-host>:5001/api/wazuh/alert --api-key "$WAZUH_INTEGRATION_TOKEN" --level 7
# bare-metal / VM manager (as root on the manager)
sudo ./install.sh --hook-url http://<agent-host>:5001/api/wazuh/alert --api-key "$WAZUH_INTEGRATION_TOKEN"
```

`install.sh` copies the scripts (`root:wazuh 0750`), adds or replaces the
`<integration>` block in `ossec.conf` between `BEGIN/END custom-soc-l1`
markers (it keeps a timestamped backup), and restarts the manager. Options:
`--groups sshd,web`, `--rule-ids 5710,5712`, `--ossec-conf <host file>` for
mounted configs, `--no-restart`, and `--uninstall`. To edit the config by
hand, see `ossec-integration.xml`.

Check delivery: `tail -f /var/ossec/logs/integrations.log` on the manager
(failures are always logged, successes only with the `debug` flag) and
`ossec.log` for integratord itself.

Endpoint behaviour: `401` for a wrong or missing token, `400` for a body that
isn't one alert object with `rule`, and `503` when the triage queue is full
(`WAZUH_INTEGRATION_QUEUE_MAX`, default 200). The script retries 429/502/503/504
twice with backoff.

---

## 3. All of it next to the bundled Wazuh stack (Docker)

```bash
cd wazuh
cp soc.env.example soc.env           # set the three tokens; LLM key if not using mock
docker compose -f generate-certs.yml run --rm generator          # first time only
./integrations/install.sh --conf-only \
    --ossec-conf config/wazuh_cluster/wazuh_manager.conf \
    --hook-url http://soc-agent:5001/api/wazuh/alert \
    --api-key "$(grep ^WAZUH_INTEGRATION_TOKEN= soc.env | cut -d= -f2-)"
docker compose -f docker-compose.yml -f docker-compose.soc.yml up -d --build
```

One service, `soc-agent`, runs `python soc.py`:

| Part | URL (host) | |
|---|---|---|
| dashboard | http://127.0.0.1:5001/?token=$DASHBOARD_TOKEN | dashboard, Approval Center, alert ingest |
| mcp | http://127.0.0.1:8765/mcp | MCP server (Bearer `SOC_MCP_TOKEN`) |
| watcher | – | polls the Wazuh indexer (`SIEM_PROVIDER=wazuh`) |

`data/` lives on the `soc_data` volume.
The manager mounts the integration scripts read-only. The lab stack really does
use `admin/admin` for the indexer, so `soc.env.example` sets
`WAZUH_ALLOW_DEFAULT_ADMIN=true`. Remove it once you change that password.
