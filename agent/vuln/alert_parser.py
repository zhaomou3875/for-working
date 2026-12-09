"""SAST 告警解析：加载 OWASP 样本清单并归一化为统一的漏洞告警对象。"""

from __future__ import annotations

import json
from pathlib import Path

from agent.vuln.models import VulnAlert, VulnSample

DEFAULT_DATASET_PATH = Path(__file__).resolve().parent / "data" / "owasp_java_samples.json"


def load_samples(
    dataset_path: Path | None = None,
    project_dir: Path | None = None,
    sample_filter: str | None = None,
) -> list[VulnSample]:
    """读取样本清单，回填告警代码行，并按需筛选举例。"""
    path = dataset_path or DEFAULT_DATASET_PATH
    payload = json.loads(path.read_text(encoding="utf-8"))
    samples: list[VulnSample] = []

    for item in payload.get("samples", []):
        sample_id = item["sample_id"]
        if sample_filter and sample_filter not in (sample_id, item["title"]):
            continue
        source_file = item["source_file"]
        source_text = ""
        if project_dir is not None:
            source_path = project_dir / source_file
            if source_path.exists():
                source_text = source_path.read_text(encoding="utf-8", errors="replace")
        code_snippet = _read_source_line(source_text, int(item["alert"]["line"]))
        alert = VulnAlert(
            rule_id=item["alert"]["rule_id"],
            cwe=item["cwe"],
            severity=item["severity"],
            file_path=source_file,
            line=int(item["alert"]["line"]),
            message=item["alert"]["message"],
            code_snippet=code_snippet,
            root_cause=str(item.get("root_cause", "")).strip(),
        )
        samples.append(
            VulnSample(
                sample_id=sample_id,
                title=item["title"],
                cwe=item["cwe"],
                owasp=item["owasp"],
                severity=item["severity"],
                source_file=source_file,
                fqcn=item["fqcn"],
                alert=alert,
                is_false_positive=bool(item["is_false_positive"]),
                business_test=item["business_test"],
                security_test=item["security_test"],
            )
        )
    return samples


def _read_source_line(source_text: str, line_no: int) -> str:
    if not source_text:
        return ""
    lines = source_text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""
