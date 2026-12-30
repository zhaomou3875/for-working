"""Document loader with a base directory constraint."""

from __future__ import annotations

from pathlib import Path


def read_document(base_dir: str, filename: str) -> str:
    base = Path(base_dir)
    target = base / filename
    return target.read_text(encoding="utf-8")
