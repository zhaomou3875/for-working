"""SARIF 2.1.0 告警解析：把 Semgrep / CodeQL / Sonar 等工具的扫描结果归一化为 VulnAlert。"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from agent.vuln.models import VulnAlert

CWE_RE = re.compile(r"(?i)\bCWE[-_ ]?(\d+)\b")
SEVERITY_BY_LEVEL = {
    "error": "High",
    "warning": "Medium",
    "note": "Low",
    "none": "Low",
}


def parse_sarif(sarif_path: Path, project_dir: Path | None = None) -> list[VulnAlert]:
    """读取一个 SARIF 2.1.0 文件，返回按结果顺序排列的 VulnAlert 列表。"""
    payload = json.loads(Path(sarif_path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("runs"), list):
        raise ValueError(f"Invalid SARIF document: {sarif_path}")

    alerts: list[VulnAlert] = []
    for run in payload["runs"]:
        rules = _index_rules(run)
        for result in run.get("results", []) or []:
            rule = _lookup_rule(result, rules)
            message = _message_text(result.get("message")) or _message_text(rule.get("shortDescription")) or ""
            rule_id = str(result.get("ruleId") or rule.get("id") or "unknown")
            cwe = _extract_cwe(rule, result, rule_id, message)
            severity = _extract_severity(rule, result)
            file_path, line, snippet = _extract_location(result)
            if project_dir is not None and not snippet:
                snippet = _read_source_line(project_dir / file_path, line)
            alerts.append(
                VulnAlert(
                    rule_id=rule_id,
                    cwe=cwe,
                    severity=severity,
                    file_path=file_path,
                    line=line,
                    message=message,
                    code_snippet=snippet,
                )
            )
    return alerts


def _index_rules(run: dict[str, Any]) -> list[dict[str, Any]]:
    tool = run.get("tool") or {}
    rules: list[dict[str, Any]] = []
    for driver in [tool.get("driver")] + list(tool.get("extensions") or []):
        if not isinstance(driver, dict):
            continue
        rules.extend(rule for rule in driver.get("rules") or [] if isinstance(rule, dict))
    return rules


def _lookup_rule(result: dict[str, Any], rules: list[dict[str, Any]]) -> dict[str, Any]:
    rule_id = result.get("ruleId")
    if rule_id:
        for rule in rules:
            if rule.get("id") == rule_id:
                return rule
    rule_index = result.get("ruleIndex")
    if isinstance(rule_index, int) and 0 <= rule_index < len(rules):
        return rules[rule_index]
    return {}


def _message_text(message: Any) -> str:
    if isinstance(message, str):
        return message.strip()
    if isinstance(message, dict):
        for key in ("text", "markdown", "id"):
            if isinstance(message.get(key), str) and message[key].strip():
                return message[key].strip()
    return ""


def _extract_cwe(
    rule: dict[str, Any],
    result: dict[str, Any],
    rule_id: str,
    message: str,
) -> str:
    texts: list[str] = [rule_id, message]
    texts.extend(_iter_strings(rule))
    texts.extend(_iter_strings(result))
    for text in texts:
        match = CWE_RE.search(text)
        if match:
            return f"CWE-{int(match.group(1))}"
    return "CWE-UNKNOWN"


def _iter_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        items: list[str] = []
        for child in value.values():
            items.extend(_iter_strings(child))
        return items
    if isinstance(value, list):
        items = []
        for child in value:
            items.extend(_iter_strings(child))
        return items
    return []


def _extract_severity(rule: dict[str, Any], result: dict[str, Any]) -> str:
    properties = rule.get("properties") or {}
    score = properties.get("security-severity") or result.get("properties", {}).get("security-severity")
    if score is not None:
        try:
            numeric = float(score)
        except (TypeError, ValueError):
            numeric = None
        if numeric is not None:
            if numeric >= 9.0:
                return "Critical"
            if numeric >= 7.0:
                return "High"
            if numeric >= 4.0:
                return "Medium"
            return "Low"

    level = str(result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning")
    return SEVERITY_BY_LEVEL.get(level.lower(), "Medium")


def _extract_location(result: dict[str, Any]) -> tuple[str, int, str]:
    for location in result.get("locations") or []:
        physical = location.get("physicalLocation") or {}
        artifact = physical.get("artifactLocation") or {}
        region = physical.get("region") or {}
        uri = artifact.get("uri") or ""
        if not uri:
            continue
        file_path = _normalize_uri(str(uri))
        line = region.get("startLine")
        try:
            line_no = int(line) if line is not None else 1
        except (TypeError, ValueError):
            line_no = 1
        snippet = ((region.get("snippet") or {}).get("text") or "").strip()
        return file_path, line_no, snippet
    return "", 1, ""


def _normalize_uri(uri: str) -> str:
    if uri.startswith("file://"):
        uri = unquote(urlparse(uri).path)
    return uri.replace("\\", "/").lstrip("/")


def _read_source_line(path: Path, line_no: int) -> str:
    if not path.exists() or not path.is_file():
        return ""
    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1].strip()
    return ""


def main(argv: list[str] | None = None) -> int:
    """命令行入口：打印归一化后的告警，便于接入真实 SAST 报告。"""
    import argparse

    parser = argparse.ArgumentParser(description="Normalize a SARIF 2.1.0 report into VulnAlert JSON.")
    parser.add_argument("sarif_path", type=Path)
    parser.add_argument("--project", type=Path, default=None)
    args = parser.parse_args(argv)
    alerts = parse_sarif(args.sarif_path, project_dir=args.project)
    print(json.dumps([alert.__dict__ for alert in alerts], indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
