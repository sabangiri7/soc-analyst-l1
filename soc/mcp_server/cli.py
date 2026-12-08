#!/usr/bin/env python3
"""
Wazuh SOC MCP server - drive your own Wazuh from any MCP client.

    python scripts/mcp_server.py                                  # stdio (Claude Desktop / Code)
    python scripts/mcp_server.py --env-file /etc/soc/prod.env     # point at a specific Wazuh
    python scripts/mcp_server.py --transport http --host 0.0.0.0 --port 8765   # needs SOC_MCP_TOKEN

Which Wazuh it talks to comes from the usual settings (.env or the process
environment): WAZUH_API_URL / WAZUH_API_USERNAME / WAZUH_API_PASSWORD for the
manager API, WAZUH_HOST / WAZUH_USERNAME / WAZUH_PASSWORD for the indexer, and
WAZUH_DASHBOARD_* for dashboards. See docs/mcp_server.md.

Write actions never run directly: they become proposals in the same Approval
Center the dashboard shows (data/approvals.json under --workdir).
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _parse(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Wazuh SOC MCP server")
    p.add_argument(
        "--transport", choices=["stdio", "http"], default=os.getenv("SOC_MCP_TRANSPORT", "stdio")
    )
    p.add_argument("--host", default=os.getenv("SOC_MCP_HOST", "127.0.0.1"))
    p.add_argument("--port", type=int, default=int(os.getenv("SOC_MCP_PORT", "8765")))
    p.add_argument(
        "--env-file",
        default=os.getenv("SOC_MCP_ENV_FILE"),
        help="load Wazuh/LLM settings from this file (overrides .env) - one file per Wazuh deployment",
    )
    p.add_argument(
        "--workdir",
        default=os.getenv("SOC_MCP_WORKDIR", str(REPO_ROOT)),
        help="directory holding data/ (approvals, audit log). Default: the repo root, "
        "so proposals are shared with the dashboard's Approval Center",
    )
    p.add_argument(
        "--allowed-host",
        action="append",
        default=[h for h in os.getenv("SOC_MCP_ALLOWED_HOSTS", "").split(",") if h.strip()],
        help="HTTP only: Host header values to accept, e.g. soc.example.com:8765 (repeatable)",
    )
    p.add_argument("--list-tools", action="store_true", help="print the exposed tools and exit")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse(argv)

    # stdout is the MCP channel on stdio - every log line goes to stderr.
    logging.basicConfig(
        level=os.getenv("SOC_MCP_LOG_LEVEL", "INFO"),
        stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )

    os.chdir(args.workdir)
    sys.path.insert(0, str(REPO_ROOT))

    # Must happen BEFORE soc/config.py is imported: its settings are read at import.
    from dotenv import load_dotenv

    if args.env_file:
        env_path = Path(args.env_file).expanduser()
        if not env_path.is_file():
            print(f"--env-file {env_path} not found", file=sys.stderr)
            return 2
        load_dotenv(env_path, override=True)
    load_dotenv(REPO_ROOT / ".env")  # fills anything still unset

    from soc.mcp_server.core import SocMCPCore

    core = SocMCPCore()

    if args.list_tools:
        for spec in core.list_tools():
            kind = "read " if spec.read_only else "write"
            print(f"{kind}  {spec.name}")
        return 0

    try:
        import mcp  # noqa: F401
    except ImportError:
        print("The 'mcp' package is required: pip install -r requirements-mcp.txt", file=sys.stderr)
        return 2

    from soc.mcp_server import server

    if args.transport == "stdio":
        import anyio

        anyio.run(server.run_stdio, core)
        return 0

    server.run_http(
        core,
        host=args.host,
        port=args.port,
        token=os.getenv("SOC_MCP_TOKEN") or None,
        allowed_hosts=[h.strip() for h in args.allowed_host if h.strip()] or None,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
