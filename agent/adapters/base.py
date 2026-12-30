"""语言适配器抽象：把编译、测试、SAST 复扫与 PoC 验证收敛为统一接口。"""

from __future__ import annotations

import re
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail
from agent.vuln.models import ScanFinding

CompileCheckOutcome = tuple[bool, list[CompileErrorDetail], str]
TestRunOutcome = tuple[bool, list[TestFailureDetail], CoverageStats, str]

_PACKAGE_RE = re.compile(r"(?m)^\s*package\s+([\w.]+)\s*;")
_CLASS_RE = re.compile(r"(?m)^\s*(?:public\s+)?(?:final\s+)?class\s+(\w+)")


@dataclass(frozen=True)
class LanguageProfile:
    """语言相关的 Prompt 与审查契约配置，用于复用语言无关的修复/审查流程。"""

    language_label: str
    framework: str
    code_fence: str
    repair_system_prompt: str
    review_file_path_example: str
    review_test_reference_example: str
    review_test_code_description: str
    review_test_code_rules: tuple[str, ...]
    output_format_instruction: str
    fix_task_rules: tuple[str, ...]


JAVA_LANGUAGE_PROFILE = LanguageProfile(
    language_label="Java",
    framework="JUnit 5",
    code_fence="java",
    repair_system_prompt="""You are a senior Java security engineer responsible for repairing SAST findings in a Spring Boot codebase.

Your task has two possible outcomes:
1. FALSE POSITIVE: if the reported code is already safe (for example the input is constrained by an enum/allowlist, a PreparedStatement is already used, or a path is normalized and prefix-checked), output exactly:
NO_ACTION_NEEDED
Do not output any explanation, markdown fence or code in that case.
2. REAL VULNERABILITY: output ONLY the complete corrected Java source file inside a single ```java ... ``` block.

Hard rules:
- Preserve every public/protected method and its signature. Do not delete business functionality, return fake constants, or add empty implementations to silence the scanner.
- Preserve the original business behavior for legitimate inputs, including return types and exception semantics.
- Follow the provided CWE repair template: use its recommended secure APIs and avoid every listed anti-pattern.
- The file must compile with Java 17 using only the dependencies already present in the project.
- Include only imports for classes that are actually used. Spring Boot 3 uses the jakarta.* namespace; never import javax.annotation.*.
- Do not rename the class or package.
""",
    review_file_path_example="src/main/java/...",
    review_test_reference_example="com.example.security.UniqueReviewTest",
    review_test_code_description="complete Java JUnit 5 test source; escape newlines as \\n in JSON",
    review_test_code_rules=(
        "- Prefer an executable JUnit 5 test in package com.example.security with a unique class name ending in ReviewTest; use only JUnit 5, AssertJ, and dependencies already in the project.",
        "- The test must PASS on a correct repair and FAIL on the current candidate when the issue is real.",
        "- Never modify production source or existing tests. For security findings, demonstrate a concrete attack that still succeeds; for regression findings, demonstrate a concrete behavior that broke.",
        "- Do not report style preferences, naming, refactoring, or speculative issues without a reproduction.",
    ),
    output_format_instruction="- Return ONLY the complete corrected Java source file inside one ```java ... ``` block. Do not return NO_ACTION_NEEDED.",
    fix_task_rules=(
        "- Address every verified issue above while preserving all public/protected method signatures and business behavior.",
        "- Use the recommended secure APIs from the CWE template; do not merely hide strings from scanners.",
        "- Keep all existing acceptance tests passing and do not modify or weaken them.",
    ),
)

DEFAULT_LANGUAGE_PROFILE = JAVA_LANGUAGE_PROFILE


@dataclass(frozen=True)
class PocProfile:
    """PoC 测试的框架、路径与模板信息，由具体语言适配器提供。"""

    language_label: str
    framework: str
    file_extension: str
    test_root: str
    code_fence: str
    tag_annotation: str
    extra_args: tuple[str, ...] = ()
    system_prompt: str = ""
    blocked_assertion_example: str = ""
    naming_style: str = "java_class"
    contract_template: tuple[str, ...] = ()

    def test_source_path(self, project_dir: Path, test_fqcn: str) -> Path:
        relative = Path(*test_fqcn.split(".")).with_suffix(self.file_extension)
        return project_dir / Path(self.test_root) / relative

    def contract_lines(self, package: str, class_name: str) -> list[str]:
        if self.contract_template:
            values = {
                "package": package or "(default package)",
                "class_name": class_name,
                "tag_annotation": self.tag_annotation,
                "blocked_assertion_example": self.blocked_assertion_example,
                "language_label": self.language_label,
                "framework": self.framework,
                "code_fence": self.code_fence,
            }
            return [line.format(**values) for line in self.contract_template]
        return [
            "",
            "## Required Test Contract",
            f"- Package: `{package or '(default package)'}`",
            f"- Test class name: `{class_name}`",
            f"- Annotate the class with `{self.tag_annotation}`.",
            "- Instantiate the target class and its dependencies using only dependencies already present in the project.",
            "- Perform a concrete malicious input/attack against the public API.",
            f"- Assert that the attack is blocked ({self.blocked_assertion_example}).",
            "- The test MUST FAIL on the current vulnerable baseline because the attack succeeds.",
            "- After a correct repair, the same test MUST PASS.",
            "- Do not modify production source or the business regression test.",
            f"- Return the complete {self.language_label} test file in one ```{self.code_fence} block.",
        ]


class LanguageAdapter(ABC):
    """确定性验证闸门的语言适配器抽象。"""

    language: ClassVar[str] = ""
    poc_profile: ClassVar[PocProfile]
    profile: ClassVar[LanguageProfile] = DEFAULT_LANGUAGE_PROFILE
    project_dir: Path

    @classmethod
    @abstractmethod
    def detect(cls, project_dir: Path) -> bool:
        """判断给定项目是否应由当前适配器处理。"""

    @abstractmethod
    def compile_or_syntax_check(self) -> CompileCheckOutcome:
        """执行编译检查；无编译阶段的动态语言可降级为语法/导入检查。"""

    @abstractmethod
    def run_tests(self, test_fqcn: str, target_fqcn: str) -> TestRunOutcome:
        """运行业务回归测试，返回与现有沙箱一致的结构化结果。"""

    @abstractmethod
    def run_sast(
        self,
        source_path: Path,
        source_code: str,
        *,
        cwe: str | None = None,
        rule_id: str | None = None,
    ) -> list[ScanFinding]:
        """对当前源码执行 SAST 复扫，可按目标 CWE 或规则 ID 过滤。"""

    @abstractmethod
    def run_poc(self, test_fqcn: str, target_fqcn: str) -> TestRunOutcome:
        """执行安全 PoC 测试，返回与业务测试一致的结构化结果。"""

    @abstractmethod
    def sandbox(self) -> Any:
        """返回底层沙箱执行上下文。"""

    def test_source_path(self, test_fqcn: str) -> Path:
        """按适配器声明的测试根目录定位测试源码。"""
        return self.poc_profile.test_source_path(self.project_dir, test_fqcn)

    def extract_source_code(self, response: Any) -> str:
        """从 LLM 响应提取候选源码；具体语言可覆盖以剥离代码围栏。"""
        raw_text = getattr(response, "raw_text", "") or ""
        return raw_text or getattr(response, "code", "") or ""

    def patch_guard_issues(self, original_code: str, patched_code: str) -> list[str]:
        """在验证门禁前检查破坏性补丁；默认使用 Java 公共方法护栏。"""
        from agent.vuln.patch_guard import check_patch

        return check_patch(original_code, patched_code)

    def infer_test_reference(self, test_code: str) -> str:
        """从复现代码推断测试引用；默认解析 Java package/class 声明。"""
        class_match = _CLASS_RE.search(test_code)
        if not class_match:
            return ""
        package_match = _PACKAGE_RE.search(test_code)
        package = package_match.group(1) if package_match else ""
        class_name = class_match.group(1)
        return f"{package}.{class_name}" if package else class_name

    def normalize_test_reference(self, reference: str) -> str:
        """归一化审查 Agent 返回的测试引用；默认去除首尾空白。"""
        return reference.strip()
