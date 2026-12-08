#!/usr/bin/env python3
"""
Wazuh -> SOC L1 triage agent integration (integratord).

The Wazuh manager runs this for every alert that matches the <integration>
block in ossec.conf. It forwards the alert, unchanged, to the triage agent's
POST /api/wazuh/alert endpoint, which queues it for L1 triage and answers
202 immediately (the LLM work never blocks integratord).

    <integration>
      <name>custom-soc-l1</name>
      <hook_url>http://soc-agent:5001/api/wazuh/alert</hook_url>
      <api_key>WAZUH_INTEGRATION_TOKEN value</api_key>
      <level>7</level>
      <alert_format>json</alert_format>
      <!-- optional: <options>{"verify_tls": true, "ca_file": "/path/ca.pem", "timeout": 10}</options> -->
    </integration>

Standard library only: it runs on the manager's embedded Python.
Exit codes: 0 delivered, 1 bad input, 2 delivery failed (integratord logs it).
"""

from __future__ import annotations

import json
import os
import ssl
import sys
import time
import urllib.error
import urllib.request

LOG_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs", "integrations.log"
)
NAME = "custom-soc-l1"
RETRYABLE = {429, 502, 503, 504}


def log(msg: str) -> None:
    line = f"{time.strftime('%a %b %d %H:%M:%S %Z %Y')} {NAME}: {msg}\n"
    try:
        with open(LOG_FILE, "a") as f:
            f.write(line)
    except OSError:
        sys.stderr.write(line)


def parse_args(argv: list[str]) -> tuple[str, str, str, dict, bool]:
    if len(argv) < 4:
        raise ValueError("usage: custom-soc-l1 <alert_file> <api_key> <hook_url> [options] [debug]")
    alert_file, api_key, hook_url = argv[1], argv[2], argv[3]
    options: dict = {}
    debug = False
    for extra in argv[4:]:
        if extra == "debug":
            debug = True
        elif extra.endswith(".options") and os.path.isfile(extra):
            with open(extra) as f:
                try:
                    loaded = json.load(f)
                    options = loaded if isinstance(loaded, dict) else {}
                except json.JSONDecodeError:
                    options = {}
    return alert_file, api_key, hook_url, options, debug


def ssl_context(hook_url: str, options: dict) -> ssl.SSLContext | None:
    if not hook_url.lower().startswith("https://"):
        return None
    if options.get("verify_tls", True) is False:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return ssl.create_default_context(cafile=options.get("ca_file") or None)


def deliver(alert: dict, api_key: str, hook_url: str, options: dict) -> tuple[int, str]:
    body = json.dumps(alert).encode()
    headers = {"Content-Type": "application/json", "User-Agent": f"wazuh-{NAME}"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    timeout = float(options.get("timeout", 10))
    ctx = ssl_context(hook_url, options)
    attempts = int(options.get("retries", 2)) + 1
    last = (0, "not attempted")
    for i in range(attempts):
        req = urllib.request.Request(hook_url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:  # noqa: S310 - operator-configured URL
                return resp.status, resp.read(500).decode(errors="replace")
        except urllib.error.HTTPError as e:
            with e:
                last = (e.code, e.read(500).decode(errors="replace"))
            if e.code not in RETRYABLE:
                return last
        except (urllib.error.URLError, OSError) as e:
            last = (0, str(e))
        if i + 1 < attempts:
            time.sleep(min(2**i, 5))
    return last


def main(argv: list[str]) -> int:
    try:
        alert_file, api_key, hook_url, options, debug = parse_args(argv)
    except ValueError as e:
        log(str(e))
        return 1
    if not hook_url.lower().startswith(("http://", "https://")):
        log(f"hook_url must be http(s): {hook_url!r}")
        return 1
    try:
        with open(alert_file) as f:
            alert = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        log(f"cannot read alert file {alert_file}: {e}")
        return 1
    if not isinstance(alert, dict):
        log("alert file does not contain a JSON object")
        return 1

    status, detail = deliver(alert, api_key, hook_url, options)
    rule = alert.get("rule") or {}
    if 200 <= status < 300:
        if debug:
            log(f"delivered alert {alert.get('id')} (rule {rule.get('id')}) -> {status}")
        return 0
    log(
        f"delivery of alert {alert.get('id')} (rule {rule.get('id')}) failed: {status} {detail[:200]}"
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
