#!/usr/bin/env python3
"""Wazuh SOC MCP server for MCP clients (Claude Desktop / Claude Code / ...).

    python scripts/mcp_server.py                          # stdio
    python scripts/mcp_server.py --env-file my-wazuh.env  # a specific Wazuh

`python soc.py` already runs it over HTTP on 127.0.0.1:8765; use this script
when a client launches the server itself (stdio). See docs/mcp_server.md.
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("soc.mcp_server.cli", run_name="__main__", alter_sys=True)
