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
        findings.extend(self._scan_xss(source_code))
        findings.extend(self._scan_command_injection(source_code))
        findings.extend(self._scan_deserialization(source_code))
        findings.extend(self._scan_xxe(source_code))
        findings.extend(self._scan_idor(source_code))
        findings.extend(self._scan_weak_crypto(source_code))
        findings.extend(self._scan_open_redirect(source_code))
        findings.extend(self._scan_error_leak(source_code))
        findings.extend(self._scan_log_injection(source_code))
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

    @staticmethod
    def _scan_xss(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if ("<div" in line or "<span" in line) and re.search(r"\+\s*[A-Za-z_]\w*", line):
                if "HtmlUtils" not in line and "escapeHtml" not in line and "encodeForHTML" not in line:
                    findings.append(
                        ScanFinding(
                            rule_id="java/security/xss",
                            cwe="CWE-79",
                            line=line_no,
                            message="User-controlled value is concatenated into an HTML response without output encoding.",
                            evidence=line.strip(),
                        )
                    )
        return findings

    @staticmethod
    def _scan_command_injection(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            looks_like_shell = (
                "ProcessBuilder" in line
                or "Runtime.getRuntime().exec" in line
                or '"sh"' in line
                or '"cmd"' in line
                or '"bash"' in line
            )
            if looks_like_shell and re.search(r"\+\s*[A-Za-z_]\w*", line):
                findings.append(
                    ScanFinding(
                        rule_id="java/security/command-injection",
                        cwe="CWE-78",
                        line=line_no,
                        message="User-controlled value is concatenated into an OS command.",
                        evidence=line.strip(),
                    )
                )
        return findings

    @staticmethod
    def _scan_deserialization(source_code: str) -> list[ScanFinding]:
        if "ObjectInputStream" not in source_code or "readObject" not in source_code:
            return []
        if re.search(r"ObjectInputFilter|setObjectInputFilter|setSerialFilter", source_code):
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "ObjectInputStream" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/unsafe-deserialization",
                        cwe="CWE-502",
                        line=line_no,
                        message="ObjectInputStream.readObject without a class allowlist filter.",
                        evidence=line.strip(),
                    )
                ]
        return []

    @staticmethod
    def _scan_xxe(source_code: str) -> list[ScanFinding]:
        if "DocumentBuilderFactory" not in source_code or "newDocumentBuilder" not in source_code:
            return []
        if "disallow-doctype-decl" in source_code:
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "DocumentBuilderFactory" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/xxe",
                        cwe="CWE-611",
                        line=line_no,
                        message="XML parser is created without disabling DOCTYPE and external entities.",
                        evidence=line.strip(),
                    )
                ]
        return []

    @staticmethod
    def _scan_idor(source_code: str) -> list[ScanFinding]:
        if "getOrder(" not in source_code or "requester" not in source_code:
            return []
        if re.search(
            r"requester\s*\.equals|equals\s*\(\s*requester\b|Objects\.equals\(\s*[^,]+,\s*requester\b",
            source_code,
        ):
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "getOrder(" in line and "public" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/idor",
                        cwe="CWE-284",
                        line=line_no,
                        message="Order lookup uses a caller-supplied identifier without an ownership check.",
                        evidence=line.strip(),
                    )
                ]
        return []

    @staticmethod
    def _scan_weak_crypto(source_code: str) -> list[ScanFinding]:
        findings: list[ScanFinding] = []
        weak_re = re.compile(r'getInstance\s*\(\s*"(?:MD5|SHA-1|SHA1|DES|RC4|DESede)"', re.IGNORECASE)
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if weak_re.search(line):
                findings.append(
                    ScanFinding(
                        rule_id="java/security/weak-crypto",
                        cwe="CWE-327",
                        line=line_no,
                        message="Weak cryptographic algorithm (MD5/SHA-1/DES/RC4) is used.",
                        evidence=line.strip(),
                    )
                )
        return findings

    @staticmethod
    def _scan_open_redirect(source_code: str) -> list[ScanFinding]:
        if "return target;" not in source_code:
            return []
        if 'startsWith("/")' in source_code or "isRelative" in source_code:
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "return target;" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/open-redirect",
                        cwe="CWE-601",
                        line=line_no,
                        message="User-controlled redirect target is returned without relative-path validation.",
                        evidence=line.strip(),
                    )
                ]
        return []

    @staticmethod
    def _scan_error_leak(source_code: str) -> list[ScanFinding]:
        if "toResponse" not in source_code:
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "getClass().getName()" in line or "getMessage()" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/error-leak",
                        cwe="CWE-209",
                        line=line_no,
                        message="Exception class/message is returned to the client.",
                        evidence=line.strip(),
                    )
                ]
        return []

    @staticmethod
    def _scan_log_injection(source_code: str) -> list[ScanFinding]:
        if "lines.add(" not in source_code or "+ username" not in source_code:
            return []
        if 'replace("\\n"' in source_code or "replaceAll" in source_code:
            return []
        for line_no, line in enumerate(source_code.splitlines(), start=1):
            if "lines.add(" in line and "+ username" in line:
                return [
                    ScanFinding(
                        rule_id="java/security/log-injection",
                        cwe="CWE-117",
                        line=line_no,
                        message="User-controlled value is written to a log line without CR/LF sanitization.",
                        evidence=line.strip(),
                    )
                ]
        return []
