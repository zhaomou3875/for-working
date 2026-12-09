"""自动 PoC 生成器：让 LLM 生成安全攻击测试，并要求它在漏洞基线上先失败。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from agent.llm_client import LLMClient, extract_java_code
from agent.maven_sandbox import MavenSandbox
from agent.models import CompileErrorDetail
from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate, format_template_for_prompt

POC_SYSTEM_PROMPT = """You are a senior Java security engineer who writes executable proof-of-concept tests.
Return ONLY one complete JUnit 5 test source file inside a single ```java ... ``` block.
The test must demonstrate a real attack against the vulnerable code and assert the secure behavior.
Do not return explanations, markdown outside the code block, or NO_ACTION_NEEDED.
"""


@dataclass
class PocGenerationResult:
    """一次成功生成的 PoC 测试及其基线校验结果。"""

    test_fqcn: str
    test_code: str
    attempts: int
    valid_on_vulnerable: bool
    feedback: str = ""


class PocGenerator:
    """生成并验证 PoC：必须在漏洞基线上失败，才可作为修复后的验收契约。"""

    def __init__(
        self,
        project_dir: Path,
        sandbox: MavenSandbox,
        llm_client: LLMClient,
        max_attempts: int = 2,
    ) -> None:
        self.project_dir = project_dir
        self.sandbox = sandbox
        self.llm = llm_client
        self.max_attempts = max_attempts

    def generate(
        self,
        sample: VulnSample,
        alert: VulnAlert,
        template: RuleTemplate | None,
        source_code: str,
        business_test_code: str = "",
    ) -> PocGenerationResult | None:
        """生成 PoC；返回 None 表示所有尝试都没能生成可验证的攻击测试。"""
        package = self._package_of(sample.fqcn)
        class_name = self._class_name_for(sample.sample_id)
        test_fqcn = f"{package}.{class_name}" if package else class_name
        test_path = (
            self.project_dir
            / "src"
            / "test"
            / "java"
            / Path(*package.split("."))
            / f"{class_name}.java"
            if package
            else self.project_dir / "src" / "test" / "java" / f"{class_name}.java"
        )
        test_path.parent.mkdir(parents=True, exist_ok=True)
        feedback = ""

        for attempt in range(1, self.max_attempts + 1):
            prompt = self._build_prompt(
                sample,
                alert,
                template,
                source_code,
                business_test_code,
                package,
                class_name,
                feedback,
            )
            try:
                response = self.llm.generate(
                    system_prompt=POC_SYSTEM_PROMPT,
                    user_prompt=prompt,
                    attempt=attempt,
                    target_class=class_name,
                )
            except Exception as exc:
                feedback = f"LLM call failed: {exc}"
                continue

            code = extract_java_code(response.code)
            if not code.strip():
                feedback = "The response did not contain Java source. Return a complete test class."
                continue
            test_path.write_text(code + "\n", encoding="utf-8")

            compiled, compile_errors, compile_raw = self.sandbox.test_compile()
            if not compiled:
                feedback = self._format_compile_feedback(compile_errors, compile_raw)
                continue

            passed_on_vulnerable, failures, _, raw = self.sandbox.run_test_class(
                test_fqcn,
                sample.fqcn,
                extra_args=["-Dsurefire.excluded.groups=none"],
            )
            if passed_on_vulnerable:
                feedback = (
                    "The generated PoC passed on the vulnerable baseline, which means it does not "
                    "actually exercise the vulnerability. It must perform a real attack and fail on "
                    "the vulnerable code, then pass after the repair."
                )
                continue
            if not failures:
                feedback = (
                    "Maven did not run a failing generated test. Check the class name, package, "
                    "JUnit annotations and compilation output, then return a complete runnable test."
                )
                continue

            return PocGenerationResult(
                test_fqcn=test_fqcn,
                test_code=code + "\n",
                attempts=attempt,
                valid_on_vulnerable=True,
                feedback="",
            )

        if test_path.exists():
            test_path.unlink()
        return None

    @staticmethod
    def _package_of(fqcn: str) -> str:
        return fqcn.rsplit(".", 1)[0] if "." in fqcn else ""

    @staticmethod
    def _class_name_for(sample_id: str) -> str:
        safe = re.sub(r"[^A-Za-z0-9_]", "_", sample_id)
        if not safe or safe[0].isdigit():
            safe = f"Sample_{safe}"
        return f"{safe}GeneratedPocTest"

    @staticmethod
    def _format_compile_feedback(errors: list[CompileErrorDetail], raw_output: str) -> str:
        if not errors:
            return "The generated PoC did not compile. Raw Maven tail:\n" + "\n".join(
                raw_output.splitlines()[-20:]
            )
        lines = ["The generated PoC did not compile. Fix these exact javac errors:"]
        for error in errors[:8]:
            lines.append(f"- Line {error.line}: {error.message}")
            if error.code_snippet:
                lines.append(f"  Code: `{error.code_snippet}`")
        return "\n".join(lines)

    def _build_prompt(
        self,
        sample: VulnSample,
        alert: VulnAlert,
        template: RuleTemplate | None,
        source_code: str,
        business_test_code: str,
        package: str,
        class_name: str,
        previous_feedback: str,
    ) -> str:
        parts = [
            "## Task",
            "Generate an executable JUnit 5 proof-of-concept (PoC) test for the following vulnerability.",
            "",
            "## Vulnerability",
            f"- Sample ID: `{sample.sample_id}`",
            f"- Title: {sample.title}",
            f"- CWE: `{alert.cwe}`",
            f"- Severity: `{alert.severity}`",
            f"- Rule: `{alert.rule_id}`",
            f"- File: `{alert.file_path}` line {alert.line}",
            f"- Alert message: {alert.message}",
            f"- Root cause: {alert.root_cause or '(derive it from the source)'}",
            "",
            "## Vulnerable Java Source",
            "```java",
            source_code.strip(),
            "```",
            "",
            "## CWE Repair Template (use its security checks as attack ideas)",
            format_template_for_prompt(template),
        ]
        if business_test_code:
            parts.extend(
                [
                    "",
                    "## Existing Business Regression Test (reference only; do not modify it)",
                    "```java",
                    business_test_code.strip(),
                    "```",
                ]
            )
        if previous_feedback:
            parts.extend(
                [
                    "",
                    "## Previous Attempt Feedback (fix this)",
                    previous_feedback,
                ]
            )
        parts.extend(
            [
                "",
                "## Required Test Contract",
                f"- Package: `{package or '(default package)'}`",
                f"- Test class name: `{class_name}`",
                '- Annotate the class with `@Tag("security-poc")`.',
                "- Instantiate the target class and its dependencies using only dependencies already present in the project.",
                "- Perform a concrete malicious input/attack against the public API.",
                "- Assert that the attack is blocked (for example, expect a SecurityException or assert an empty/safe result).",
                "- The test MUST FAIL on the current vulnerable baseline because the attack succeeds.",
                "- After a correct repair, the same test MUST PASS.",
                "- Do not modify production source or the business regression test.",
                "- Return the complete Java test file in one ```java block.",
            ]
        )
        return "\n".join(parts)
