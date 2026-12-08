#!/usr/bin/env python3
"""Build and send a daily/weekly triage digest.

Usage: python scripts/digest.py --help
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("soc.triage.digest", run_name="__main__", alter_sys=True)
