"""Diagnostic probe helper used by the Python vulnerability benchmark."""

from __future__ import annotations

import subprocess
import sys


def run_probe(target: str) -> str:
    script = "import sys; print('probe:' + sys.argv[1])"
    completed = subprocess.run(
        [sys.executable, "-c", script, target],
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()
