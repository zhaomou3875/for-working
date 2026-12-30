"""风险修复分级模板库：按 CWE + 风险等级检索修复范式与反模式约束。"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_TEMPLATES_PATH = Path(__file__).resolve().parents[2] / "templates" / "cwe_rules.json"
DEFAULT_PYTHON_TEMPLATES_PATH = Path(__file__).resolve().parents[2] / "templates" / "cwe_rules_python.json"


@dataclass
class RuleTemplate:
    """单个 CWE 对应的风险修复模板。"""

    cwe: str
    severity: str
    title: str
    root_cause: str
    recommended_apis: list[str] = field(default_factory=list)
    anti_patterns: list[str] = field(default_factory=list)
    repair_strategy: str = ""
    business_invariants: list[str] = field(default_factory=list)
    security_checks: list[str] = field(default_factory=list)


def load_templates(templates_path: Path | None = None) -> dict[str, RuleTemplate]:
    """加载模板库并按 CWE 建立索引（同 CWE 出现多次时后加载覆盖前项）。"""
    path = templates_path or DEFAULT_TEMPLATES_PATH
    payload = json.loads(path.read_text(encoding="utf-8"))
    result: dict[str, RuleTemplate] = {}
    for item in payload.get("templates", []):
        result[item["cwe"]] = RuleTemplate(
            cwe=item["cwe"],
            severity=item.get("severity", ""),
            title=item.get("title", ""),
            root_cause=item.get("root_cause", ""),
            recommended_apis=list(item.get("recommended_apis", [])),
            anti_patterns=list(item.get("anti_patterns", [])),
            repair_strategy=item.get("repair_strategy", ""),
            business_invariants=list(item.get("business_invariants", [])),
            security_checks=list(item.get("security_checks", [])),
        )
    return result


def retrieve_template(templates: dict[str, RuleTemplate], cwe: str) -> RuleTemplate | None:
    """按 CWE 检索模板；未命中返回 None，由调用方降级为无模板修复（用于消融实验）。"""
    return templates.get(cwe)


def format_template_for_prompt(template: RuleTemplate | None) -> str:
    """把模板渲染为 Prompt 中的结构化约束段。"""
    if template is None:
        return "No CWE-specific template available. Rely on secure coding best practices."
    return "\n".join(
        [
            f"CWE: {template.cwe} / {template.title} (severity: {template.severity})",
            f"Root cause: {template.root_cause}",
            "Recommended secure APIs:",
            *[f"- {item}" for item in template.recommended_apis],
            "Anti-patterns to avoid:",
            *[f"- {item}" for item in template.anti_patterns],
            f"Repair strategy: {template.repair_strategy}",
            "Business invariants that must be preserved:",
            *[f"- {item}" for item in template.business_invariants],
            "Security checks that will be executed:",
            *[f"- {item}" for item in template.security_checks],
        ]
    )
