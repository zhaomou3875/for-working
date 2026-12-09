"""轻量 SAST 复扫器：内置确定性 Java 安全规则，支持对修复后的源码做目标 CWE 复扫。"""

from __future__ import annotations

import re

from agent.vuln.models import ScanFinding

SQL_KEYWORD_RE = re.compile(r"(?i)\b(?:select|insert|update|delete)\b")
SQL_CONCAT_RE = re.compile(r"(?:\+\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*\+)")
SECRET_ASSIGN_RE = re.compile(
    r'(?i)\b(?:[\w$]*(?:secret|password|passwd|api[_-]?key|token)[\w$]*)\s*=\s*"[^"]{8,}"'
)
INTERNAL_ADDRESS_GUARD_RE = re.compile(
    r"(?i)(?:InetAddress|isLoopbackAddress|isSiteLocalAddress|isLinkLocalAddress|isAnyLocalAddress|ALLOWED_HOSTS?|allowlist)"
)
PATH_GUARD_RE = re.compile(r"(?:\.normalize\s*\(\s*\)|\.startsWith\s*\()")


class SecurityScanner:
    """一组可解释、可离线运行的安全规则，用于修复后的 SAST 复扫门禁。"""

    def scan_source(self, source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        findings.extend(self._scan_sql_injection(source_code))
        findings.extend(self._scan_path_traversal(source_code))
        findings.extend(self._scan_ssrf(source_code))
        findings.extend(self._scan_spel_injection(source_code))
        findings.extend(self._scan_hardcoded_secret(source_code))
        return sorted(findings, key=lambda item: (item.line, item.rule_id))

    @staticmethod
    def _scan_sql_injection(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue
            if SQL_KEYWORD_RE.search(line) and SQL_CONCAT_RE.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="java/security/sql-injection",
                        cwe="CWE-89",
                        line=line_no,
                        message="SQL keyword appears together with string concatenation.",
                        evidence=stripped,
                    )
                )
        return findings

    @staticmethod
    def _scan_path_traversal(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        if "Files.readString" not in source_code and "Files.readAllBytes" not in source_code:
            return findings
        if PATH_GUARD_RE.search(source_code):
            return findings
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "Files.readString" in line or "Files.readAllBytes" in line:
                findings.append(
                    ScanFinding(
                        rule_id="java/security/path-traversal",
                        cwe="CWE-22",
                        line=line_no,
                        message="File read sink without normalize/startsWith guard.",
                        evidence=line.strip(),
                    )
                )
                break
        return findings

    @staticmethod
    def _scan_ssrf(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        if not re.search(r"new\s+(?:URI|URL)\s*\(", source_code):
            return findings
        if INTERNAL_ADDRESS_GUARD_RE.search(source_code):
            return findings
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if re.search(r"new\s+(?:URI|URL)\s*\(", line):
                findings.append(
                    ScanFinding(
                        rule_id="java/security/ssrf",
                        cwe="CWE-918",
                        line=line_no,
                        message="Outbound URL target is parsed without internal-address validation.",
                        evidence=line.strip(),
                    )
                )
                break
        return findings

    @staticmethod
    def _scan_spel_injection(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        if "SpelExpressionParser" not in source_code or "StandardEvaluationContext" not in source_code:
            return findings
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "StandardEvaluationContext" in line:
                findings.append(
                    ScanFinding(
                        rule_id="java/security/spel-injection",
                        cwe="CWE-94",
                        line=line_no,
                        message="SpEL expression evaluated with StandardEvaluationContext.",
                        evidence=line.strip(),
                    )
                )
                break
        return findings

    @staticmethod
    def _scan_hardcoded_secret(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if SECRET_ASSIGN_RE.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="java/security/hardcoded-secret",
                        cwe="CWE-798",
                        line=line_no,
                        message="Hardcoded credential literal assigned to a secret-like field.",
                        evidence=line.strip(),
                    )
                )
        return findings
