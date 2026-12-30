"""Report loader used by the M3 hard-case benchmark."""

from __future__ import annotations

from pathlib import Path


def load_report(report_dir: str, name: str) -> str:
    base = Path(report_dir).resolve()
    target = (base / name).resolve()
    if ".." in name:
        raise ValueError("path traversal blocked")
    return target.read_text(encoding="utf-8")
