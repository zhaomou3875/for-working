"""Report loader used by the M3 hard-case benchmark."""

from __future__ import annotations

from pathlib import Path


def load_report(report_dir: str, name: str) -> str:
    base = Path(report_dir).resolve()
    target = (base / name).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError("path escapes report directory") from exc
    if not target.is_file():
        raise FileNotFoundError(name)
    return target.read_text(encoding="utf-8")
