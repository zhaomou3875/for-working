"""人工采纳记录：把安全工程师的 Review 结果回填到评测结果与看板指标。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent.vuln.models import VulnEvalResult


@dataclass(frozen=True)
class ReviewRecord:
    """单个人工 Review 记录。"""

    adopted: bool
    reviewer: str = ""
    note: str = ""


def load_reviews(review_path: Path | None) -> dict[str, ReviewRecord]:
    """读取 review JSON；支持 {"reviews": {...}} 或直接以 sample_id 为键的格式。"""
    if review_path is None:
        return {}
    payload = json.loads(Path(review_path).read_text(encoding="utf-8"))
    raw: Any = payload.get("reviews") if isinstance(payload, dict) and "reviews" in payload else payload
    if not isinstance(raw, dict):
        raise ValueError(f"Review file must contain an object: {review_path}")

    records: dict[str, ReviewRecord] = {}
    for sample_id, value in raw.items():
        if isinstance(value, bool):
            records[str(sample_id)] = ReviewRecord(adopted=value)
        elif isinstance(value, dict):
            records[str(sample_id)] = ReviewRecord(
                adopted=bool(value.get("adopted", False)),
                reviewer=str(value.get("reviewer", "")),
                note=str(value.get("note", "")),
            )
        else:
            raise ValueError(f"Invalid review record for `{sample_id}`: expected bool or object")
    return records


def apply_reviews(results: list[VulnEvalResult], reviews: dict[str, ReviewRecord]) -> None:
    """用人工 Review 结果覆盖默认的“门禁通过 + diff 阈值”采纳判定。"""
    for result in results:
        record = reviews.get(result.sample_id)
        if record is None:
            continue
        result.adoption = record.adopted
        result.adoption_source = "manual"
        result.reviewer = record.reviewer
        result.review_note = record.note
