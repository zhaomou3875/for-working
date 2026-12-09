"""核心数据模型：定义验证流水线各阶段、Spring Boot 角色、错误详情、覆盖率与评估轨迹结构。"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any


class VerificationStage(str, Enum):
    """确定性验证流水线的各个阶段（按拦截成本由低到高排列）。"""

    STATIC_CHECK = "static_check"
    COMPILE = "compile"
    TEST_EXECUTION = "test_execution"
    MUTATION_CHECK = "mutation_check"
    PASSED = "passed"
    LLM_ERROR = "llm_error"


class SpringRole(str, Enum):
    """Java 类在 Spring Boot 分层架构中的角色，决定推荐的测试策略。"""

    CONTROLLER = "controller"
    SERVICE = "service"
    COMPONENT = "component"
    REPOSITORY = "repository"
    ENTRY_POINT = "entry_point"
    DTO_OR_MODEL = "dto_or_model"
    PLAIN = "plain"


@dataclass
class ProjectProfile:
    """从 pom.xml 自动探测出的构建与测试生态画像（是否 Spring Boot、Mockito、MockMvc 等）。"""

    is_spring_boot: bool = False
    spring_boot_version: str = ""
    has_mockito: bool = False
    has_assertj: bool = False
    has_mockmvc: bool = False


@dataclass
class JavaClassContext:
    """从目标 Java 工程中抽取出的单个待测类及其依赖上下文。"""

    class_name: str
    package_name: str
    fqcn: str
    source_path: Path
    test_path: Path
    source_code: str
    spring_role: SpringRole = SpringRole.PLAIN
    # 同包、显式 import 或通配符 import 命中的项目内部类源码（防编译幻觉）
    related_sources: dict[str, str] = field(default_factory=dict)


@dataclass
class CoverageStats:
    """JaCoCo 行覆盖率与分支覆盖率计数器。"""

    line_covered: int = 0
    line_missed: int = 0
    branch_covered: int = 0
    branch_missed: int = 0

    @property
    def line_rate(self) -> float:
        total = self.line_covered + self.line_missed
        return round((self.line_covered / total) * 100, 2) if total > 0 else 0.0

    @property
    def branch_rate(self) -> float:
        total = self.branch_covered + self.branch_missed
        return round((self.branch_covered / total) * 100, 2) if total > 0 else 0.0


@dataclass
class CompileErrorDetail:
    """结构化的 javac 编译错误信息（精确定位到行号和出错代码行）。"""

    file_path: str
    line: int
    column: int | None
    message: str
    code_snippet: str = ""


@dataclass
class TestFailureDetail:
    """结构化的 JUnit Surefire 断言失败或运行时异常详情。"""

    test_class: str
    test_method: str
    failure_type: str
    message: str
    stack_trace: str = ""


@dataclass
class MutationResult:
    """轻量级变异测试结果：衡量生成的测试集真实抓 Bug 的能力。"""

    total_mutants: int = 0
    killed_mutants: int = 0
    survived_descriptions: list[str] = field(default_factory=list)
    error_note: str = ""

    @property
    def mutation_score(self) -> float:
        if self.total_mutants == 0:
            return 0.0
        return round((self.killed_mutants / self.total_mutants) * 100, 2)


@dataclass
class StaticCheckResult:
    """静态防“假通过”检查器的输出。"""

    passed: bool
    issues: list[str] = field(default_factory=list)
    test_method_count: int = 0
    assertion_count: int = 0


@dataclass
class AttemptTrace:
    """单次生成或自我修复尝试的完整追踪记录（用于审计和成本分析）。"""

    attempt: int
    stage_reached: VerificationStage
    passed: bool
    duration_ms: int
    prompt_tokens: int = 0
    completion_tokens: int = 0
    cost_usd: float = 0.0
    static_issues: list[str] = field(default_factory=list)
    compile_errors: list[CompileErrorDetail] = field(default_factory=list)
    test_failures: list[TestFailureDetail] = field(default_factory=list)
    mutation_result: MutationResult | None = None
    feedback_sent: str = ""
    raw_error: str = ""


@dataclass
class FileEvalResult:
    """单个 Java 类在闭环测试后的最终评测汇总。"""

    fqcn: str
    class_name: str
    test_class_name: str
    spring_role: str
    pass_at_1: bool
    pass_within_k: bool
    attempts_used: int
    max_retries: int
    final_stage: VerificationStage
    baseline_coverage: CoverageStats
    final_coverage: CoverageStats
    mutation_score: float | None
    total_duration_ms: int
    total_prompt_tokens: int
    total_completion_tokens: int
    total_cost_usd: float
    generated_test_path: str
    traces: list[AttemptTrace] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
