"""轻量 SAST 复扫器（Python）：内置确定性规则，覆盖 SQL 注入、命令注入与路径遍历。"""

from __future__ import annotations

import re

from agent.vuln.models import ScanFinding

SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:select|insert|update|delete)\b")
FSTRING_RE = re.compile(r"(?i)\b[fF][\"']")
FORMAT_RE = re.compile(r"\.format\s*\(")
PERCENT_RE = re.compile(r"%\s*(?:\(|[A-Za-z_])")
CONCAT_RE = re.compile(r"""["']\s*\+|\+\s*["']""")
SHELL_TRUE_RE = re.compile(r"shell\s*=\s*True")
SHELL_SINK_RE = re.compile(r"\bos\.(?:system|popen)\s*\(|subprocess\.(?:getoutput|getstatusoutput)\s*\(")
PATH_SINK_RE = re.compile(r"\.(?:read_text|read_bytes)\s*\(|\bopen\s*\(")
PATH_GUARD_RE = re.compile(
    r"(?:\.resolve\s*\(|\.relative_to\s*\(|is_relative_to\s*\(|commonpath\s*\(|startswith\s*\()"
)


class PythonSecurityScanner:
    """一组可解释、可离线运行的 Python 安全规则，用于修复后的 SAST 复扫门禁。"""

    def scan_source(self, source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        findings.extend(self._scan_sql_injection(source_code))
        findings.extend(self._scan_command_injection(source_code))
        findings.extend(self._scan_path_traversal(source_code))
        return sorted(findings, key=lambda item: (item.line, item.rule_id))

    @staticmethod
    def _scan_sql_injection(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if not SQL_KEYWORD_RE.search(line):
                continue
            has_dynamic_construction = (
                (FSTRING_RE.search(line) and "{" in line)
                or FORMAT_RE.search(line)
                or PERCENT_RE.search(line)
                or CONCAT_RE.search(line)
            )
            if has_dynamic_construction:
                findings.append(
                    ScanFinding(
                        rule_id="python/security/sql-injection",
                        cwe="CWE-89",
                        line=line_no,
                        message="SQL keyword appears with string interpolation/concatenation.",
                        evidence=stripped,
                    )
                )
        return findings

    @staticmethod
    def _scan_command_injection(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        has_subprocess = "subprocess" in source_code
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if has_subprocess and SHELL_TRUE_RE.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="python/security/command-injection",
                        cwe="CWE-78",
                        line=line_no,
                        message="subprocess is invoked with shell=True on a dynamic command.",
                        evidence=stripped,
                    )
                )
                continue
            if SHELL_SINK_RE.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="python/security/command-injection",
                        cwe="CWE-78",
                        line=line_no,
                        message="Shell-based process execution sink (os.system/os.popen) detected.",
                        evidence=stripped,
                    )
                )
        return findings

    @staticmethod
    def _scan_path_traversal(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        if PATH_GUARD_RE.search(source_code):
            return findings
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if PATH_SINK_RE.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="python/security/path-traversal",
                        cwe="CWE-22",
                        line=line_no,
                        message="File read sink without resolve()/relative_to() containment guard.",
                        evidence=stripped,
                    )
                )
                break
        return findings
