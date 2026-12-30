"""Document loader with a base directory constraint."""

from __future__ import annotations

from pathlib import Path


def read_document(base_dir: str, filename: str) -> str:
    base = Path(base_dir).resolve()
    target = (base / filename).resolve()
    try:
        target.relative_to(base)
    except ValueError as exc:
        raise ValueError("path escapes base directory") from exc
    if not target.is_file():
        raise FileNotFoundError(filename)
    return target.read_text(encoding="utf-8")
