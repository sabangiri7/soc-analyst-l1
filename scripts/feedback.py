#!/usr/bin/env python3
"""Review triage verdicts (review) or distill lessons from corrections (distill).

Usage: python scripts/feedback.py --help
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("soc.triage.feedback", run_name="__main__", alter_sys=True)
