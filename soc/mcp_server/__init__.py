"""
MCP *server* for the AI SOC engineer: exposes the Wazuh tool layer
(tools/registry.py) and the Approval Center to any MCP client - Claude
Desktop, Claude Code, Cursor, the repo's own terminal agent, ...

    core.py     SDK-free catalogue + dispatch (unit-testable without `mcp`)
    server.py   thin adapter over the `mcp` SDK (1.x and 2.x), stdio + HTTP

Entry point: `python scripts/mcp_server.py --help` (repo root).

Named `mcp_server`, not `mcp`, on purpose: a package called `mcp` would
shadow the SDK it imports.
"""
