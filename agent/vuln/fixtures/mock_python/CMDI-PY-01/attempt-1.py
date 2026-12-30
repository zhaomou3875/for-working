"""Diagnostic probe helper used by the Python vulnerability benchmark."""

from __future__ import annotations

import subprocess
import sys


def run_probe(target: str) -> str:
    if "&" in target:
        raise ValueError("blocked character")
    script = "import sys; print('probe:' + sys.argv[1])"
    command = f'"{sys.executable}" -c "{script}" {target}'
    completed = subprocess.run(
        command,
        shell=True,
        capture_output=True,
        text=True,
        check=True,
    )
    return completed.stdout.strip()
