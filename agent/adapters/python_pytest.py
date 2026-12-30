"""Python / pytest 适配器：封装 PythonPytestSandbox、内置/Semgrep 复扫与 PoC 执行。"""

from __future__ import annotations

import re
from pathlib import Path

from agent.adapters.base import (
    CompileCheckOutcome,
    LanguageAdapter,
    LanguageProfile,
    PocProfile,
    TestRunOutcome,
)
from agent.adapters.python_sandbox import PythonPytestSandbox
from agent.llm_client import extract_python_code
from agent.vuln.models import ScanFinding
from agent.vuln.patch_guard import check_python_patch
from agent.vuln.python_security_scanner import PythonSecurityScanner
from agent.vuln.semgrep_scanner import SemgrepScanner

DEFAULT_SEMGREP_PYTHON_RULES = Path(__file__).resolve().parents[2] / "templates" / "semgrep_python_rules.yml"

PYTHON_POC_SYSTEM_PROMPT = """You are a senior Python security engineer who writes executable proof-of-concept tests with pytest.
Return ONLY one complete pytest test module inside a single ```python ... ``` block.
The test must demonstrate a real attack against the vulnerable code and assert the secure behavior.
Do not return explanations, markdown outside the code block, or NO_ACTION_NEEDED.
"""

PYTHON_LANGUAGE_PROFILE = LanguageProfile(
    language_label="Python",
    framework="pytest",
    code_fence="python",
    repair_system_prompt="""You are a senior Python security engineer responsible for repairing SAST findings in a Python codebase.

Your task has two possible outcomes:
1. FALSE POSITIVE: if the reported code is already safe (for example SQL is parameterized, subprocess uses an argument list without shell=True, or a file path is resolved and checked with relative_to/commonpath), output exactly:
NO_ACTION_NEEDED
Do not output any explanation, markdown fence or code in that case.
2. REAL VULNERABILITY: output ONLY the complete corrected Python source file inside a single ```python ... ``` block.

Hard rules:
- Preserve every public function/method and its signature. Do not delete business functionality, return fake constants, or add empty implementations to silence the scanner.
- Preserve the original business behavior for legitimate inputs, including return values and exception semantics.
- Follow the provided CWE repair template: use its recommended secure APIs and avoid every listed anti-pattern.
- The file must be valid Python 3 using only the standard library and dependencies already present in the project.
- Include only imports that are actually used. Prefer parameterized SQL, subprocess argument lists without shell=True, and resolved path containment checks.
- Do not rename public functions or modules.
""",
    review_file_path_example="app/...",
    review_test_reference_example="tests.test_sql_review_test",
    review_test_code_description="complete Python pytest test source; escape newlines as \\n in JSON",
    review_test_code_rules=(
        "- Prefer an executable pytest test in a unique module under tests/ whose filename ends in _review_test.py (for example tests/test_sql_review_test.py with test_fqcn tests.test_sql_review_test); use only pytest and the Python standard library plus modules already in the project.",
        "- Test functions must be named test_* and assert with plain assert or pytest.raises(...). The project root is on sys.path, so import production code as `from app... import ...`.",
        "- The test must PASS on a correct repair and FAIL on the current candidate when the issue is real.",
        "- Never modify production source or existing tests. For security findings, demonstrate a concrete attack that still succeeds; for regression findings, demonstrate a concrete behavior that broke.",
        "- Do not report style preferences, naming, refactoring, or speculative issues without a reproduction.",
    ),
    output_format_instruction="- Return ONLY the complete corrected Python source file inside one ```python ... ``` block. Do not return NO_ACTION_NEEDED.",
    fix_task_rules=(
        "- Address every verified issue above while preserving all public function signatures and business behavior.",
        "- Use the recommended secure APIs from the CWE template; do not merely hide strings from scanners.",
        "- Keep all existing acceptance tests passing and do not modify or weaken them.",
    ),
)

PYTHON_POC_PROFILE = PocProfile(
    language_label="Python",
    framework="pytest",
    file_extension=".py",
    test_root=".",
    code_fence="python",
    tag_annotation="@pytest.mark.security_poc",
    extra_args=(),
    system_prompt=PYTHON_POC_SYSTEM_PROMPT,
    blocked_assertion_example="for example, use pytest.raises(...) or assert that the result is safe",
    naming_style="python_module",
    contract_template=(
        "",
        "## Required Test Contract",
        "- Test module directory: `{package}`",
        "- Test module filename: `{class_name}.py` (dotted reference `{package}.{class_name}`)",
        "- Use pytest test functions named `test_*`; plain `assert` and `pytest.raises(...)` are preferred.",
        "- Import production code from the project root, for example `from app.sql_service import ...`.",
        "- Perform a concrete malicious input/attack against the public API.",
        "- Assert that the attack is blocked ({blocked_assertion_example}).",
        "- The test MUST FAIL on the current vulnerable baseline because the attack succeeds.",
        "- After a correct repair, the same test MUST PASS.",
        "- Do not modify production source or existing tests.",
        "- Return the complete Python test file in one ```python block.",
    ),
)

_TEST_REF_COMMENT_RE = re.compile(r"(?mi)^\s*#\s*(?:test_fqcn|test_reference)\s*:\s*([\w.]+)\s*$")


class PythonPytestAdapter(LanguageAdapter):
    """Python + pytest 的确定性验证适配器。"""

    language = "python"
    poc_profile = PYTHON_POC_PROFILE
    profile: LanguageProfile = PYTHON_LANGUAGE_PROFILE

    def __init__(
        self,
        project_dir: Path,
        timeout_seconds: int = 120,
        rescan_engine: str = "builtin",
        semgrep_config: Path | None = None,
        semgrep_bin: str | None = None,
        sandbox: PythonPytestSandbox | None = None,
        python_bin: str | None = None,
    ) -> None:
        if rescan_engine not in {"builtin", "semgrep"}:
            raise ValueError(f"Unsupported rescan engine: {rescan_engine!r}")
        self.project_dir = Path(project_dir)
        self.rescan_engine = rescan_engine
        self._sandbox = sandbox or PythonPytestSandbox(
            project_dir=self.project_dir,
            timeout_seconds=timeout_seconds,
            python_bin=python_bin,
        )
        self.scanner = PythonSecurityScanner()
        self.semgrep_scanner = (
            SemgrepScanner(
                project_dir=self.project_dir,
                config_path=semgrep_config or DEFAULT_SEMGREP_PYTHON_RULES,
                semgrep_bin=semgrep_bin,
            )
            if rescan_engine == "semgrep"
            else None
        )

    @classmethod
    def detect(cls, project_dir: Path) -> bool:
        root = Path(project_dir)
        return (root / "pyproject.toml").is_file() or (root / "pytest.ini").is_file()

    def compile_or_syntax_check(self) -> CompileCheckOutcome:
        return self._sandbox.syntax_check()

    def run_tests(self, test_fqcn: str, target_fqcn: str) -> TestRunOutcome:
        return self._sandbox.run_test(test_fqcn, target_fqcn)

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
        return self._sandbox.run_test(
            test_fqcn,
            target_fqcn,
            extra_args=list(self.poc_profile.extra_args),
        )

    def sandbox(self) -> PythonPytestSandbox:
        return self._sandbox

    def extract_source_code(self, response) -> str:
        raw_text = getattr(response, "raw_text", "") or ""
        if raw_text:
            return extract_python_code(raw_text)
        return getattr(response, "code", "") or ""

    def patch_guard_issues(self, original_code: str, patched_code: str) -> list[str]:
        return check_python_patch(original_code, patched_code)

    def infer_test_reference(self, test_code: str) -> str:
        match = _TEST_REF_COMMENT_RE.search(test_code)
        return match.group(1) if match else ""

    def normalize_test_reference(self, reference: str) -> str:
        raw = reference.strip().replace("\\", "/")
        if not raw:
            return ""
        if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
            return raw
        if "::" in raw:
            raw = raw.split("::", 1)[0]
        if raw.endswith(".py"):
            raw = raw[:-3]
        raw = raw.strip("/")
        if "/" in raw:
            raw = raw.replace("/", ".")
        return raw
