#!/usr/bin/env python3
"""AI SOC engineer as a terminal agent (REPL, one-shot, approvals).

Usage: python scripts/engineer.py --help
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("cli.engineer", run_name="__main__", alter_sys=True)
