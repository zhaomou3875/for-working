"""语言适配器抽象：把编译、测试、SAST 复扫与 PoC 验证收敛为统一接口。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Any, ClassVar

from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail
from agent.vuln.models import ScanFinding

CompileCheckOutcome = tuple[bool, list[CompileErrorDetail], str]
TestRunOutcome = tuple[bool, list[TestFailureDetail], CoverageStats, str]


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

    def test_source_path(self, project_dir: Path, test_fqcn: str) -> Path:
        relative = Path(*test_fqcn.split(".")).with_suffix(self.file_extension)
        return project_dir / Path(self.test_root) / relative

    def contract_lines(self, package: str, class_name: str) -> list[str]:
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
