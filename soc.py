#!/usr/bin/env python3
"""
Start the SOC agent - one command, every setting from .env:

    python3 soc.py                  # everything, SIEM = SIEM_PROVIDER from .env
    python3 soc.py --siem wazuh     # same, but pull alerts from Wazuh

--siem is the only option. It picks which SIEM platform to pull alerts from and
must be one whose credentials are configured in .env (the error lists them).

What starts (each part can be switched off in .env):

    dashboard   web UI, Approval Center, Wazuh alert ingest   DASHBOARD_HOST:DASHBOARD_PORT
    watcher     polls the SIEM and triages new alerts          START_WATCHER=true
    mcp         Wazuh MCP server (Streamable HTTP, /mcp)        START_MCP=true, SOC_MCP_HOST:SOC_MCP_PORT

Ctrl+C stops everything. If the dashboard exits, the rest is stopped too.
"""

from __future__ import annotations

import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
os.chdir(REPO_ROOT)  # data/, seed_data/ and .env are all relative to the repo
sys.path.insert(0, str(REPO_ROOT))

# Keys each LLM provider cannot work without (openai-compatible endpoints such
# as a local Ollama legitimately run keyless, so they are not listed).
_LLM_KEYS = {"anthropic": "ANTHROPIC_API_KEY", "google": "GOOGLE_API_KEY"}
_LOOPBACK = ("127.0.0.1", "localhost", "::1")


def _parse_args(configured: list[str], argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="soc.py",
        description="Start the SOC agent (dashboard + watcher + MCP server) from .env.",
        epilog="Configured SIEM platforms in .env: " + ", ".join(configured),
    )
    parser.add_argument(
        "--siem",
        metavar="PLATFORM",
        help="SIEM platform to pull alerts from; must be configured in .env "
        "(default: SIEM_PROVIDER). Configured now: " + ", ".join(configured),
    )
    return parser.parse_args(argv)


class Launcher:
    def __init__(self) -> None:
        self.children: dict[str, subprocess.Popen] = {}
        self.log_handles: list = []
        self.stopping = False

    # ------------------------------------------------------------------ #
    def start(self, name: str, module: str, env: dict[str, str], log_path: Path | None) -> None:
        out = None
        if log_path is not None:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            out = open(log_path, "ab")  # noqa: SIM115 - closed in shutdown()
            self.log_handles.append(out)
        self.children[name] = subprocess.Popen(
            [sys.executable, "-m", module],
            env=env,
            stdout=out,
            stderr=subprocess.STDOUT if out else None,
            start_new_session=True,  # Ctrl+C reaches us; we stop children in order
        )

    def shutdown(self, *_: object) -> None:
        if self.stopping:
            return
        self.stopping = True
        print("\n[soc] stopping ...", flush=True)
        for proc in self.children.values():
            if proc.poll() is None:
                proc.terminate()
        deadline = time.time() + 15
        for name, proc in self.children.items():
            try:
                proc.wait(timeout=max(0.1, deadline - time.time()))
            except subprocess.TimeoutExpired:
                proc.kill()
                print(f"[soc] {name} did not stop in time - killed")
        for fh in self.log_handles:
            fh.close()
        print("[soc] stopped.")

    def supervise(self) -> int:
        reported: set[str] = set()
        while not self.stopping:
            for name, proc in self.children.items():
                code = proc.poll()
                if code is None or name in reported:
                    continue
                reported.add(name)
                if name == "dashboard":
                    print(f"[soc] dashboard exited (code {code}) - stopping everything.")
                    self.shutdown()
                    return code or 1
                # The watcher can be stopped from the dashboard; that is not an error.
                print(f"[soc] {name} exited (code {code}); the dashboard keeps running.")
            time.sleep(1)
        return 0


def main(argv: list[str] | None = None) -> int:
    from soc.config import cfg
    from soc.ops import agent_control as ac
    from soc.ops.siem_providers import configured_platforms

    configured = configured_platforms()
    args = _parse_args(configured, argv)

    siem = (args.siem or cfg.SIEM_PROVIDER or "").strip().lower()
    if args.siem and siem not in configured:
        print(
            f"error: --siem {args.siem!r} is not configured in .env.\n"
            f"       Configured platforms: {', '.join(configured)}\n"
            "       Add that platform's credentials to .env (see .env.example) and retry.",
            file=sys.stderr,
        )
        return 2

    env = dict(os.environ)
    env["SIEM_PROVIDER"] = siem
    env["PYTHONPATH"] = os.pathsep.join(p for p in (str(REPO_ROOT), env.get("PYTHONPATH")) if p)
    env["PYTHONUNBUFFERED"] = "1"

    notes: list[str] = []
    launcher = Launcher()

    # -- dashboard ------------------------------------------------------- #
    if cfg.DASHBOARD_HOST not in _LOOPBACK and not (cfg.DASHBOARD_TOKEN or cfg.DASHBOARD_USERS):
        print(
            f"error: DASHBOARD_HOST={cfg.DASHBOARD_HOST} exposes the dashboard on the network "
            "without auth. Set DASHBOARD_TOKEN in .env (or use 127.0.0.1).",
            file=sys.stderr,
        )
        return 2
    launcher.start("dashboard", "soc.web.dashboard", env, None)

    # -- watcher --------------------------------------------------------- #
    watcher = "off (START_WATCHER=false)"
    if cfg.START_WATCHER:
        llm = (cfg.LLM_PROVIDER or "").lower()
        key = _LLM_KEYS.get(llm)
        if siem not in configured and not cfg.MOCK_MODE:
            watcher = f"not started - SIEM_PROVIDER={siem!r} has no credentials in .env"
            notes.append(f"configured SIEM platforms: {', '.join(configured)}")
        elif key and not getattr(cfg, key, ""):
            watcher = f"not started - LLM_PROVIDER={llm} needs {key} in .env"
        else:
            log = ac.log_file_path("default")
            launcher.start("watcher", ac.WATCHER_MODULE, env, log)
            source = "mock (MOCK_MODE=true)" if cfg.MOCK_MODE else siem
            watcher = f"running - SIEM {source}, every {cfg.AGENT_POLL_INTERVAL}s, log {log}"

    # -- MCP server ------------------------------------------------------ #
    mcp = "off (START_MCP=false)"
    if cfg.START_MCP:
        token = os.getenv("SOC_MCP_TOKEN", "")
        try:
            import mcp as _mcp_sdk  # noqa: F401
        except ImportError:
            mcp = "not started - run: pip install -r requirements-mcp.txt"
        else:
            if cfg.SOC_MCP_HOST not in _LOOPBACK and not token:
                mcp = f"not started - SOC_MCP_HOST={cfg.SOC_MCP_HOST} needs SOC_MCP_TOKEN in .env"
            else:
                mcp_env = dict(env, SOC_MCP_TRANSPORT="http")
                launcher.start("mcp", "soc.mcp_server.cli", mcp_env, None)
                mcp = f"http://{cfg.SOC_MCP_HOST}:{cfg.SOC_MCP_PORT}/mcp"

    token_hint = "/?token=<DASHBOARD_TOKEN>" if cfg.DASHBOARD_TOKEN else ""
    print("=" * 66)
    print(" SOC agent")
    print(f"   dashboard : http://{cfg.DASHBOARD_HOST}:{cfg.DASHBOARD_PORT}{token_hint}")
    print(f"   watcher   : {watcher}")
    print(f"   mcp       : {mcp}")
    print(f"   llm       : {cfg.LLM_PROVIDER}{'  (MOCK_MODE=true)' if cfg.MOCK_MODE else ''}")
    for note in notes:
        print(f"   note      : {note}")
    print("   Ctrl+C to stop")
    print("=" * 66, flush=True)

    signal.signal(signal.SIGINT, launcher.shutdown)
    signal.signal(signal.SIGTERM, launcher.shutdown)
    try:
        return launcher.supervise()
    finally:
        launcher.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
