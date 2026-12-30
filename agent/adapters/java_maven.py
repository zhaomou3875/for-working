"""Java / Maven 适配器：封装 MavenSandbox、JUnit 5、内置/Semgrep 复扫与 PoC 执行。"""

from __future__ import annotations

from pathlib import Path

from agent.adapters.base import (
    JAVA_LANGUAGE_PROFILE,
    CompileCheckOutcome,
    LanguageAdapter,
    LanguageProfile,
    PocProfile,
    TestRunOutcome,
)
from agent.llm_client import extract_java_code
from agent.maven_sandbox import MavenSandbox
from agent.vuln.models import ScanFinding
from agent.vuln.security_scanner import SecurityScanner
from agent.vuln.semgrep_scanner import SemgrepScanner

JAVA_POC_SYSTEM_PROMPT = """You are a senior Java security engineer who writes executable proof-of-concept tests.
Return ONLY one complete JUnit 5 test source file inside a single ```java ... ``` block.
The test must demonstrate a real attack against the vulnerable code and assert the secure behavior.
Do not return explanations, markdown outside the code block, or NO_ACTION_NEEDED.
"""

JAVA_POC_PROFILE = PocProfile(
    language_label="Java",
    framework="JUnit 5",
    file_extension=".java",
    test_root="src/test/java",
    code_fence="java",
    tag_annotation='@Tag("security-poc")',
    extra_args=("-Dsurefire.excluded.groups=none",),
    system_prompt=JAVA_POC_SYSTEM_PROMPT,
    blocked_assertion_example="for example, expect a SecurityException or assert an empty/safe result",
)


class JavaMavenAdapter(LanguageAdapter):
    """Java + Maven + JUnit 5 的确定性验证适配器。"""

    language = "java"
    poc_profile = JAVA_POC_PROFILE
    profile: LanguageProfile = JAVA_LANGUAGE_PROFILE

    def __init__(
        self,
        project_dir: Path,
        timeout_seconds: int = 120,
        offline: bool = False,
        rescan_engine: str = "builtin",
        semgrep_config: Path | None = None,
        semgrep_bin: str | None = None,
        sandbox: MavenSandbox | None = None,
    ) -> None:
        if rescan_engine not in {"builtin", "semgrep"}:
            raise ValueError(f"Unsupported rescan engine: {rescan_engine!r}")
        self.project_dir = Path(project_dir)
        self.rescan_engine = rescan_engine
        self._sandbox = sandbox or MavenSandbox(
            project_dir=self.project_dir,
            timeout_seconds=timeout_seconds,
            offline=offline,
        )
        self.scanner = SecurityScanner()
        self.semgrep_scanner = (
            SemgrepScanner(
                project_dir=self.project_dir,
                config_path=semgrep_config,
                semgrep_bin=semgrep_bin,
            )
            if rescan_engine == "semgrep"
            else None
        )

    @classmethod
    def detect(cls, project_dir: Path) -> bool:
        return (Path(project_dir) / "pom.xml").is_file()

    def compile_or_syntax_check(self) -> CompileCheckOutcome:
        return self._sandbox.test_compile()

    def run_tests(self, test_fqcn: str, target_fqcn: str) -> TestRunOutcome:
        return self._sandbox.run_test_class(test_fqcn, target_fqcn)

    def run_sast(
        self,
        source_path: Path,
        source_code: str,
        *,
        cwe: str | None = None,
        rule_id: str | None = None,
    ) -> list[ScanFinding]:
        if self.semgrep_scanner is not None:
            findings = self.semgrep_scanner.scan_file(source_path)
        else:
            findings = self.scanner.scan_source(source_code)
        if cwe is None and rule_id is None:
            return findings
        return [
            finding
            for finding in findings
            if (cwe is not None and finding.cwe == cwe)
            or (rule_id is not None and finding.rule_id == rule_id)
        ]

    def run_poc(self, test_fqcn: str, target_fqcn: str) -> TestRunOutcome:
        return self._sandbox.run_test_class(
            test_fqcn,
            target_fqcn,
            extra_args=list(self.poc_profile.extra_args),
        )

    def sandbox(self) -> MavenSandbox:
        return self._sandbox

    def extract_source_code(self, response) -> str:
        raw_text = getattr(response, "raw_text", "") or ""
        if raw_text:
            return extract_java_code(raw_text)
        return getattr(response, "code", "") or ""
