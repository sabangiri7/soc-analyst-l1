#!/usr/bin/env python3
"""Triage one batch of alerts and exit: demo (seed alerts) or live (SIEM_PROVIDER from .env).

Usage: python scripts/triage_once.py --help
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("soc.triage.batch", run_name="__main__", alter_sys=True)
