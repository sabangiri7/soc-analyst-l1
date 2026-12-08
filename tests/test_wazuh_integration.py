"""Wazuh -> triage push path: the integratord script
(wazuh/integrations/custom-soc-l1.py) and POST /api/wazuh/alert."""

from __future__ import annotations

import importlib.util
import json
import os
import queue
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

os.environ.setdefault("MOCK_MODE", "true")
os.environ.setdefault("LLM_PROVIDER", "mock")

from soc.config import cfg  # noqa: E402
from soc.web import dashboard as dash  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "wazuh" / "integrations" / "custom-soc-l1.py"

ALERT = {
    "id": "1765166400.12345",
    "rule": {"id": "5712", "level": 10, "description": "sshd: brute force", "groups": ["sshd"]},
    "agent": {"id": "001", "name": "web-01"},
    "full_log": "Invalid user admin from 203.0.113.7",
    "data": {"srcip": "203.0.113.7", "srcuser": "admin"},
}


def _load_script():
    spec = importlib.util.spec_from_file_location("custom_soc_l1", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAlertEndpoint(unittest.TestCase):
    def setUp(self):
        dash.app.config["TESTING"] = True
        self.client = dash.app.test_client()
        self.q: queue.Queue = queue.Queue(maxsize=2)
        self.patches = [
            mock.patch.object(cfg, "DASHBOARD_TOKEN", "admintok"),
            mock.patch.object(cfg, "DASHBOARD_USERS", ""),
            mock.patch.object(cfg, "WAZUH_INTEGRATION_TOKEN", "inttok"),
            mock.patch.object(dash, "_wazuh_alert_queue", return_value=self.q),
            mock.patch.object(dash, "_wazuh_queue", self.q),
        ]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()

    def post(self, body, token=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return self.client.post("/api/wazuh/alert", json=body, headers=headers)

    def test_integration_token_accepted_and_queued(self):
        r = self.post(ALERT, "inttok")
        self.assertEqual(r.status_code, 202)
        self.assertEqual(r.get_json()["rule_id"], "5712")
        raw, _received = self.q.get_nowait()
        self.assertEqual(raw["id"], ALERT["id"])

    def test_admin_token_also_accepted(self):
        self.assertEqual(self.post(ALERT, "admintok").status_code, 202)

    def test_rejects_missing_or_wrong_token(self):
        self.assertEqual(self.post(ALERT).status_code, 401)
        self.assertEqual(self.post(ALERT, "nope").status_code, 401)
        self.assertTrue(self.q.empty())

    def test_integration_token_is_scoped_to_this_route(self):
        r = self.client.get("/api/providers", headers={"Authorization": "Bearer inttok"})
        self.assertEqual(r.status_code, 401)

    def test_bad_body(self):
        self.assertEqual(self.post({"no": "rule"}, "inttok").status_code, 400)
        self.assertEqual(self.post([1, 2], "inttok").status_code, 400)

    def test_queue_full_is_503(self):
        self.post(ALERT, "inttok")
        self.post(ALERT, "inttok")
        self.assertEqual(self.post(ALERT, "inttok").status_code, 503)

    def test_token_required_even_when_dashboard_auth_off(self):
        with mock.patch.object(cfg, "DASHBOARD_TOKEN", ""):
            self.assertEqual(self.post(ALERT).status_code, 401)
            self.assertEqual(self.post(ALERT, "inttok").status_code, 202)


class TestTriageWorker(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.log = Path(self.tmp.name) / "triage.jsonl"
        self.p = mock.patch.object(cfg, "TRIAGE_LOG_PATH", str(self.log))
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.tmp.cleanup()

    def _entries(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()]

    def test_success_is_logged_with_normalized_alert(self):
        from agent.triage_agent import TriageResult

        agent = mock.Mock()
        agent.triage.return_value = TriageResult(
            verdict="true_positive",
            confidence=0.9,
            recommended_action="escalate_to_l2",
            rationale="r",
            evidence_used=[],
        )
        dash._wazuh_triage_one(agent, ALERT, "2026-01-01T00:00:00")
        (entry,) = self._entries()
        self.assertEqual(entry["source"], "wazuh-integration")
        self.assertEqual(entry["alert"]["src_ip"], "203.0.113.7")
        self.assertEqual(entry["alert"]["host"], "web-01")
        self.assertEqual(entry["result"]["verdict"], "true_positive")

    def test_failure_is_logged_not_dropped(self):
        dash._wazuh_triage_one(None, ALERT, "2026-01-01T00:00:00")
        (entry,) = self._entries()
        self.assertTrue(entry["needs_human_review"])
        self.assertTrue(entry["result"]["verdict_error"])


class _Handler(BaseHTTPRequestHandler):
    status = 202
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).seen.append((self.headers.get("Authorization"), json.loads(body)))
        self.send_response(type(self).status)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


class TestIntegrationScript(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load_script()
        cls.srv = HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}/api/wazuh/alert"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        _Handler.seen = []
        _Handler.status = 202
        self.tmp = tempfile.TemporaryDirectory()
        self.alert_file = Path(self.tmp.name) / "alert.json"
        self.alert_file.write_text(json.dumps(ALERT))
        self.logp = mock.patch.object(self.mod, "log")
        self.log = self.logp.start()

    def tearDown(self):
        self.logp.stop()
        self.tmp.cleanup()

    def test_delivers_alert_with_bearer(self):
        rc = self.mod.main(["x", str(self.alert_file), "tok", self.url])
        self.assertEqual(rc, 0)
        self.assertEqual(_Handler.seen, [("Bearer tok", ALERT)])

    def test_auth_failure_is_not_retried(self):
        _Handler.status = 401
        rc = self.mod.main(["x", str(self.alert_file), "tok", self.url])
        self.assertEqual(rc, 2)
        self.assertEqual(len(_Handler.seen), 1)

    def test_retryable_status_retried(self):
        _Handler.status = 503
        opts = Path(self.tmp.name) / "x.options"
        opts.write_text(json.dumps({"retries": 1}))
        with mock.patch.object(self.mod.time, "sleep"):
            rc = self.mod.main(["x", str(self.alert_file), "tok", self.url, str(opts)])
        self.assertEqual(rc, 2)
        self.assertEqual(len(_Handler.seen), 2)

    def test_bad_inputs(self):
        self.assertEqual(self.mod.main(["x"]), 1)
        self.assertEqual(self.mod.main(["x", "/nonexistent", "tok", self.url]), 1)
        self.assertEqual(self.mod.main(["x", str(self.alert_file), "tok", "file:///etc/passwd"]), 1)


if __name__ == "__main__":
    unittest.main()
