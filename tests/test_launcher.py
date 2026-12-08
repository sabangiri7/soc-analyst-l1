"""soc.py - the one-command launcher - and the --siem/.env contract."""

from __future__ import annotations

import io
import os
import runpy
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

os.environ.setdefault("MOCK_MODE", "true")
os.environ.setdefault("LLM_PROVIDER", "mock")

from soc.config import cfg  # noqa: E402
from soc.ops import siem_providers  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
_cwd = os.getcwd()
LAUNCHER = runpy.run_path(str(REPO / "soc.py"))  # imports only; main() is not run
os.chdir(_cwd)  # soc.py chdirs to the repo root at import


class TestConfiguredPlatforms(unittest.TestCase):
    def test_mock_always_configured(self):
        self.assertIn("mock", siem_providers.configured_platforms())

    def test_env_example_placeholders_do_not_count(self):
        with (
            mock.patch.object(cfg, "SPLUNK_HOST", "https://splunk.yourcorp.local:8089"),
            mock.patch.object(cfg, "WAZUH_HOST", ""),
        ):
            platforms = siem_providers.configured_platforms()
        self.assertNotIn("splunk", platforms)
        self.assertNotIn("wazuh", platforms)

    def test_real_values_count(self):
        with mock.patch.object(cfg, "WAZUH_HOST", "https://wazuh.corp.local:9200"):
            self.assertIn("wazuh", siem_providers.configured_platforms())


class TestLauncher(unittest.TestCase):
    def run_main(self, argv, **cfg_overrides):
        Launcher = LAUNCHER["Launcher"]
        started: list[tuple[str, str, dict]] = []
        patches = [mock.patch.object(cfg, k, v) for k, v in cfg_overrides.items()]
        patches += [
            mock.patch.object(
                Launcher, "start", lambda self, n, m, env, log: started.append((n, m, env))
            ),
            mock.patch.object(Launcher, "supervise", lambda self: 0),
            mock.patch.object(Launcher, "shutdown", lambda self, *a: None),
            mock.patch("signal.signal"),
        ]
        out, err = io.StringIO(), io.StringIO()
        for p in patches:
            p.start()
        try:
            with redirect_stdout(out), redirect_stderr(err):
                rc = LAUNCHER["main"](argv)
        finally:
            for p in patches:
                p.stop()
            os.chdir(_cwd)
        return rc, started, out.getvalue(), err.getvalue()

    def test_unconfigured_siem_is_refused_with_the_configured_list(self):
        with mock.patch.object(cfg, "QRADAR_HOST", ""):
            rc, started, _, err = self.run_main(["--siem", "qradar"])
        self.assertEqual(rc, 2)
        self.assertEqual(started, [])
        self.assertIn("not configured in .env", err)
        self.assertIn("mock", err)

    def test_starts_dashboard_watcher_and_mcp_with_the_chosen_siem(self):
        rc, started, out, _ = self.run_main(
            ["--siem", "mock"], START_WATCHER=True, START_MCP=True, LLM_PROVIDER="mock"
        )
        self.assertEqual(rc, 0)
        names = [n for n, _, _ in started]
        self.assertEqual(names[0], "dashboard")
        self.assertIn("watcher", names)
        for _, _, env in started:
            self.assertEqual(env["SIEM_PROVIDER"], "mock")
        self.assertIn("dashboard :", out)

    def test_switches_in_env_turn_parts_off(self):
        rc, started, out, _ = self.run_main([], START_WATCHER=False, START_MCP=False)
        self.assertEqual([n for n, _, _ in started], ["dashboard"])
        self.assertIn("START_WATCHER=false", out)

    def test_missing_llm_key_skips_watcher_not_dashboard(self):
        rc, started, out, _ = self.run_main(
            ["--siem", "mock"], LLM_PROVIDER="anthropic", ANTHROPIC_API_KEY="", START_MCP=False
        )
        self.assertEqual([n for n, _, _ in started], ["dashboard"])
        self.assertIn("ANTHROPIC_API_KEY", out)

    def test_network_bind_without_token_is_refused(self):
        rc, started, _, err = self.run_main(
            [], DASHBOARD_HOST="0.0.0.0", DASHBOARD_TOKEN="", DASHBOARD_USERS=""
        )
        self.assertEqual(rc, 2)
        self.assertEqual(started, [])
        self.assertIn("DASHBOARD_TOKEN", err)


if __name__ == "__main__":
    unittest.main()
