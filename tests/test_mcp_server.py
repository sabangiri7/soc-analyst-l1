"""Tests for the Wazuh MCP server (soc/mcp_server/, scripts/mcp_server.py).

The core tests need no `mcp` package and no Wazuh: the registry/executor are
patched and the Approval Center / audit / triage stores point at a temp dir.
The transport tests run only when the optional `mcp` package is installed.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("MOCK_MODE", "true")
os.environ.setdefault("LLM_PROVIDER", "mock")

from cli.mcp_client import MCPManager, mcp_available  # noqa: E402
from soc.config import cfg  # noqa: E402
from soc.core import approvals  # noqa: E402
from soc.mcp_server.core import SocMCPCore  # noqa: E402

REPO = Path(__file__).resolve().parent.parent


class _TempStores(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = Path(self.tmp.name)
        self.patches = [
            mock.patch.object(cfg, "APPROVALS_PATH", str(d / "approvals.json"), create=True),
            mock.patch.object(cfg, "AUDIT_LOG_PATH", str(d / "audit.jsonl"), create=True),
            mock.patch.object(cfg, "TRIAGE_LOG_PATH", str(d / "triage.jsonl"), create=True),
        ]
        for p in self.patches:
            p.start()
        self.dir = d

    def tearDown(self):
        for p in self.patches:
            p.stop()
        self.tmp.cleanup()

    def core(self, **kw):
        from tools.base import ToolContext

        def factory(user, agent="mcp_server"):
            return ToolContext(wazuh=mock.Mock(), indexer=mock.Mock(), user=user, agent=agent)

        return SocMCPCore(ctx_factory=factory, user="tester", **kw)


class TestCatalogue(_TempStores):
    def test_registry_tools_exposed_with_permission_hints(self):
        from tools import registry

        specs = {s.name: s for s in self.core().list_tools()}
        for name in registry.tool_names():
            self.assertIn(name, specs)
        self.assertTrue(specs["search_wazuh_alerts"].read_only)
        self.assertFalse(specs["create_wazuh_rule"].read_only)
        self.assertIn("PROPOSE", specs["create_wazuh_rule"].description)
        self.assertIn("EXECUTE", specs["delete_wazuh_rule"].description)

    def test_approve_and_execute_hidden_by_default(self):
        names = {s.name for s in self.core(allow_approve=False, allow_execute=False).list_tools()}
        self.assertNotIn("approve_proposal", names)
        self.assertNotIn("execute_proposal", names)
        for always in ("list_proposals", "get_proposal", "reject_proposal", "get_triage_results"):
            self.assertIn(always, names)
        out = self.core(allow_approve=False).call_tool("approve_proposal", {"proposal_id": "x"})
        self.assertTrue(out.is_error)
        self.assertIn("SOC_MCP_ALLOW_APPROVE", out.text)

    def test_opt_in_exposes_them(self):
        names = {s.name for s in self.core(allow_approve=True, allow_execute=True).list_tools()}
        self.assertIn("approve_proposal", names)
        self.assertIn("execute_proposal", names)


class TestDispatch(_TempStores):
    def test_read_tool_result_is_wrapped_as_data(self):
        with mock.patch(
            "tools.registry.execute", return_value={"status": "ok", "result": {"hits": [1]}}
        ) as ex:
            out = self.core().call_tool("search_wazuh_alerts", {"query": "x"})
        self.assertFalse(out.is_error)
        self.assertIn("<TOOL_OUTPUT", out.text)
        self.assertEqual(ex.call_args[0][1:], ("search_wazuh_alerts", {"query": "x"}))

    def test_write_tool_returns_pending_proposal_not_a_write(self):
        out = self.core().call_tool(
            "propose_action", {"action": "contact owner", "reason": "evidence"}
        )
        self.assertFalse(out.is_error)
        self.assertIn("APPROVAL REQUIRED - nothing has been changed", out.text)
        pid = out.data["proposal"]["id"]
        self.assertEqual(approvals.get_proposal(pid)["status"], "pending")
        self.assertIn("dashboard Approval Center", out.text)

    def test_tool_error_and_unknown_tool(self):
        with mock.patch(
            "tools.registry.execute", return_value={"status": "error", "error": "boom"}
        ):
            out = self.core().call_tool("get_wazuh_rules", {})
        self.assertTrue(out.is_error)
        self.assertIn("boom", out.text)
        self.assertTrue(self.core().call_tool("no_such_tool", {}).is_error)

    def test_bad_arguments_do_not_crash(self):
        out = self.core().call_tool("get_proposal", {"wrong": 1})
        self.assertTrue(out.is_error)


class TestApprovalFlow(_TempStores):
    def _proposal(self, action="create_wazuh_rule", permission="propose"):
        return approvals.create_proposal(
            action=action, reason="r", payload={"rule_xml": "<x/>"}, permission=permission
        )

    def test_list_get_reject(self):
        p = self._proposal()
        core = self.core()
        listed = core.call_tool("list_proposals", {"status": "pending"})
        self.assertEqual(listed.data["proposals"][0]["id"], p["id"])
        self.assertFalse(core.call_tool("get_proposal", {"proposal_id": p["id"]}).is_error)
        self.assertFalse(core.call_tool("reject_proposal", {"proposal_id": p["id"]}).is_error)
        self.assertEqual(approvals.get_proposal(p["id"])["status"], "rejected")
        self.assertTrue(core.call_tool("reject_proposal", {"proposal_id": p["id"]}).is_error)

    def test_approve_then_execute_runs_stored_payload_once(self):
        p = self._proposal()
        core = self.core(allow_approve=True, allow_execute=True)
        self.assertFalse(core.call_tool("approve_proposal", {"proposal_id": p["id"]}).is_error)
        with mock.patch("tools.registry.execute", return_value={"ok": True}) as ex:
            out = core.call_tool("execute_proposal", {"proposal_id": p["id"]})
            self.assertFalse(out.is_error, out.text)
            self.assertEqual(ex.call_args[0][1:], ("create_wazuh_rule", {"rule_xml": "<x/>"}))
            again = core.call_tool("execute_proposal", {"proposal_id": p["id"]})
        self.assertTrue(again.is_error)  # single use
        self.assertEqual(ex.call_count, 1)
        self.assertEqual(approvals.get_proposal(p["id"])["status"], "executed")

    def test_execute_level_needs_confirm(self):
        p = self._proposal(action="delete_wazuh_rule", permission="execute")
        core = self.core(allow_approve=True, allow_execute=True)
        core.call_tool("approve_proposal", {"proposal_id": p["id"]})
        with mock.patch("tools.registry.execute", return_value={"ok": True}) as ex:
            out = core.call_tool("execute_proposal", {"proposal_id": p["id"]})
            self.assertTrue(out.is_error)
            self.assertIn("confirmation", out.text)
            ex.assert_not_called()
            out = core.call_tool("execute_proposal", {"proposal_id": p["id"], "confirm": True})
        self.assertFalse(out.is_error, out.text)

    def test_unapproved_cannot_execute(self):
        p = self._proposal()
        core = self.core(allow_approve=True, allow_execute=True)
        with mock.patch("tools.registry.execute") as ex:
            out = core.call_tool("execute_proposal", {"proposal_id": p["id"]})
        self.assertTrue(out.is_error)
        ex.assert_not_called()

    def test_manual_action_is_not_burned(self):
        p = self._proposal(action="call the asset owner")
        core = self.core(allow_approve=True, allow_execute=True)
        core.call_tool("approve_proposal", {"proposal_id": p["id"]})
        out = core.call_tool("execute_proposal", {"proposal_id": p["id"]})
        self.assertTrue(out.is_error)
        self.assertIn("MANUAL", out.text)
        self.assertEqual(approvals.get_proposal(p["id"])["status"], "approved")


class TestTriageResults(_TempStores):
    def test_reads_latest_first_and_filters(self):
        rows = [
            {
                "alert": {"alert_id": "a1"},
                "result": {"verdict": "benign"},
                "needs_human_review": False,
            },
            {"alert": {"alert_id": "a2"}, "result": {"verdict": "tp"}, "needs_human_review": True},
        ]
        Path(cfg.TRIAGE_LOG_PATH).write_text(
            "\n".join(json.dumps(r) for r in rows) + "\nnot json\n"
        )
        out = self.core().call_tool("get_triage_results", {})
        self.assertEqual([r["alert_id"] for r in out.data["results"]], ["a2", "a1"])
        out = self.core().call_tool("get_triage_results", {"needs_human_review_only": True})
        self.assertEqual([r["alert_id"] for r in out.data["results"]], ["a2"])

    def test_missing_log(self):
        out = self.core().call_tool("get_triage_results", {})
        self.assertFalse(out.is_error)


class TestConnectionStatus(_TempStores):
    def test_reports_each_surface_without_raising(self):
        from soc.mcp_server.core import _Unavailable

        ctx = mock.Mock()
        ctx.wazuh = _Unavailable("Wazuh manager API", RuntimeError("no password"))
        ctx.indexer.connector.test_connection.return_value = {"ok": True, "detail": "up"}
        core = SocMCPCore(ctx_factory=lambda *a: ctx, user="t")
        out = core.call_tool("wazuh_connection_status", {})
        self.assertFalse(out.data["manager_api"]["ok"])
        self.assertIn("no password", out.data["manager_api"]["error"])
        self.assertTrue(out.data["indexer"]["ok"])


@unittest.skipUnless(mcp_available(), "optional 'mcp' package not installed")
class TestTransports(unittest.TestCase):
    def test_http_refuses_network_bind_without_token(self):
        from soc.mcp_server import server

        with self.assertRaises(SystemExit):
            server.build_http_app(SocMCPCore(ctx_factory=lambda *a: None), host="0.0.0.0")
        self.assertTrue(server.is_loopback("127.0.0.1"))
        self.assertFalse(server.is_loopback("0.0.0.0"))

    def test_bearer_gate(self):
        from soc.mcp_server.server import BearerAuth

        async def inner(scope, receive, send):
            await send({"type": "http.response.start", "status": 200, "headers": []})

        async def status_for(path, headers):
            sent = []

            async def send(msg):
                sent.append(msg)

            await BearerAuth(inner, "tok")(
                {"type": "http", "path": path, "headers": headers}, None, send
            )
            return sent[0]["status"]

        run = asyncio.run
        self.assertEqual(run(status_for("/mcp", [])), 401)
        self.assertEqual(run(status_for("/mcp", [(b"authorization", b"Bearer nope")])), 401)
        self.assertEqual(run(status_for("/mcp", [(b"authorization", b"Bearer tok")])), 200)
        self.assertEqual(run(status_for("/healthz", [])), 200)

    def test_stdio_end_to_end(self):
        with tempfile.TemporaryDirectory() as wd:
            mgr = MCPManager(
                {
                    "soc": {
                        "command": sys.executable,
                        "args": [str(REPO / "scripts" / "mcp_server.py"), "--workdir", wd],
                        "env": {"MOCK_MODE": "true", "LLM_PROVIDER": "mock"},
                        "read_only_tools": ["list_proposals"],
                    }
                }
            )
            try:
                self.assertEqual(mgr.start_all(), {"soc": None})
                ids = {t.name for t in mgr.tools()}
                self.assertIn("search_wazuh_alerts", ids)
                self.assertNotIn("execute_proposal", ids)
                res = mgr.call("mcp__soc__propose_action", {"action": "x y", "reason": "r"})
                self.assertIn("APPROVAL REQUIRED", res["text"])
                self.assertTrue((Path(wd) / "data" / "approvals.json").exists())
            finally:
                mgr.close()


if __name__ == "__main__":
    unittest.main()
