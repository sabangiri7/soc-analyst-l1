#!/usr/bin/env python3
"""Rotate and prune the JSONL logs under data/.

Usage: python scripts/rotate_logs.py --help
"""

import runpy
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
runpy.run_module("soc.ops.log_rotation", run_name="__main__", alter_sys=True)
