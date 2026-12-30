"""自动 PoC 生成器：让 LLM 生成安全攻击测试，并要求它在漏洞基线上先失败。"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agent.adapters.base import LanguageAdapter, PocProfile
from agent.adapters.java_maven import JAVA_POC_PROFILE, JAVA_POC_SYSTEM_PROMPT
from agent.llm_client import LLMClient, extract_java_code
from agent.models import CompileErrorDetail
from agent.vuln.models import VulnAlert, VulnSample
from agent.vuln.rule_templates import RuleTemplate, format_template_for_prompt

POC_SYSTEM_PROMPT = JAVA_POC_SYSTEM_PROMPT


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
        sandbox: Any | None,
        llm_client: LLMClient,
        max_attempts: int = 2,
        poc_profile: PocProfile | None = None,
        adapter: LanguageAdapter | None = None,
    ) -> None:
        if adapter is None and sandbox is None:
            raise ValueError("PocGenerator requires either a sandbox or a language adapter.")
        self.project_dir = project_dir
        self.sandbox = sandbox
        self.llm = llm_client
        self.max_attempts = max_attempts
        self.adapter = adapter
        self.poc_profile = poc_profile or (adapter.poc_profile if adapter is not None else JAVA_POC_PROFILE)

    def generate(
        self,
        sample: VulnSample,
        alert: VulnAlert,
        template: RuleTemplate | None,
        source_code: str,
        business_test_code: str = "",
    ) -> PocGenerationResult | None:
        """生成 PoC；返回 None 表示所有尝试都没能生成可验证的攻击测试。"""
        if self.poc_profile.naming_style == "python_module":
            safe = re.sub(r"[^A-Za-z0-9_]", "_", sample.sample_id).lower()
            if not safe or safe[0].isdigit():
                safe = f"sample_{safe}"
            package = "tests"
            class_name = f"test_{safe}_generated_poc"
        else:
            package = self._package_of(sample.fqcn)
            class_name = self._class_name_for(sample.sample_id)
        test_fqcn = f"{package}.{class_name}" if package else class_name
        test_path = self.poc_profile.test_source_path(self.project_dir, test_fqcn)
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
                    system_prompt=self.poc_profile.system_prompt,
                    user_prompt=prompt,
                    attempt=attempt,
                    target_class=class_name,
                )
            except Exception as exc:
                feedback = f"LLM call failed: {exc}"
                continue

            if self.adapter is not None:
                code = self.adapter.extract_source_code(response).strip()
            else:
                code = extract_java_code(response.code).strip()
            if not code.strip():
                feedback = (
                    f"The response did not contain {self.poc_profile.language_label} source. "
                    "Return a complete test file."
                )
                continue
            test_path.write_text(code + "\n", encoding="utf-8")

            if self.adapter is not None:
                compiled, compile_errors, compile_raw = self.adapter.compile_or_syntax_check()
            else:
                compiled, compile_errors, compile_raw = self.sandbox.test_compile()
            if not compiled:
                feedback = self._format_compile_feedback(compile_errors, compile_raw)
                continue

            if self.adapter is not None:
                passed_on_vulnerable, failures, _, raw = self.adapter.run_poc(test_fqcn, sample.fqcn)
            else:
                passed_on_vulnerable, failures, _, raw = self.sandbox.run_test_class(
                    test_fqcn,
                    sample.fqcn,
                    extra_args=list(self.poc_profile.extra_args),
                )
            if passed_on_vulnerable:
                feedback = (
                    "The generated PoC passed on the vulnerable baseline, which means it does not "
                    "actually exercise the vulnerability. It must perform a real attack and fail on "
                    "the vulnerable code, then pass after the repair."
                )
                continue
            if not failures:
                if self.poc_profile.language_label == "Java":
                    feedback = (
                        "Maven did not run a failing generated test. Check the class name, package, "
                        "JUnit annotations and compilation output, then return a complete runnable test."
                    )
                else:
                    feedback = (
                        f"{self.poc_profile.framework} did not run a failing generated test. Check the "
                        "test module name, dotted reference, test_* functions and output, then return a complete runnable test."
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

    def _format_compile_feedback(self, errors: list[CompileErrorDetail], raw_output: str) -> str:
        if self.poc_profile.language_label == "Java":
            if not errors:
                return "The generated PoC did not compile. Raw Maven tail:\n" + "\n".join(
                    raw_output.splitlines()[-20:]
                )
            lines = ["The generated PoC did not compile. Fix these exact javac errors:"]
        else:
            if not errors:
                return "The generated PoC failed syntax check. Raw tail:\n" + "\n".join(
                    raw_output.splitlines()[-20:]
                )
            lines = ["The generated PoC failed syntax check. Fix these exact errors:"]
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
        profile = self.poc_profile
        parts = [
            "## Task",
            f"Generate an executable {profile.framework} proof-of-concept (PoC) test for the following vulnerability.",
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
            f"## Vulnerable {profile.language_label} Source",
            f"```{profile.code_fence}",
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
                    f"```{profile.code_fence}",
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
        parts.extend(profile.contract_lines(package, class_name))
        return "\n".join(parts)
