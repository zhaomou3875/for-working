"""语言适配器：为编译、回归测试、SAST 复扫与 PoC 验证提供统一抽象。"""

from __future__ import annotations

from pathlib import Path

from agent.adapters.base import (
    DEFAULT_LANGUAGE_PROFILE,
    JAVA_LANGUAGE_PROFILE,
    CompileCheckOutcome,
    LanguageAdapter,
    LanguageProfile,
    PocProfile,
    TestRunOutcome,
)
from agent.adapters.java_maven import JAVA_POC_PROFILE, JAVA_POC_SYSTEM_PROMPT, JavaMavenAdapter
from agent.adapters.python_pytest import (
    PYTHON_LANGUAGE_PROFILE,
    PYTHON_POC_PROFILE,
    PYTHON_POC_SYSTEM_PROMPT,
    PythonPytestAdapter,
)


def create_adapter(
    project_dir: Path,
    timeout_seconds: int = 120,
    rescan_engine: str = "builtin",
    semgrep_config: Path | None = None,
) -> LanguageAdapter:
    """按项目特征自动选择语言适配器（Java Maven / Python pytest）。"""
    project_dir = Path(project_dir)
    if JavaMavenAdapter.detect(project_dir):
        return JavaMavenAdapter(
            project_dir=project_dir,
            timeout_seconds=timeout_seconds,
            rescan_engine=rescan_engine,
            semgrep_config=semgrep_config,
        )
    if PythonPytestAdapter.detect(project_dir):
        return PythonPytestAdapter(
            project_dir=project_dir,
            timeout_seconds=timeout_seconds,
            rescan_engine=rescan_engine,
            semgrep_config=semgrep_config,
        )
    raise ValueError(
        f"Could not detect a supported project language under {project_dir} "
        "(expected pom.xml, pyproject.toml or pytest.ini)."
    )


__all__ = [
    "CompileCheckOutcome",
    "DEFAULT_LANGUAGE_PROFILE",
    "JAVA_LANGUAGE_PROFILE",
    "JAVA_POC_PROFILE",
    "JAVA_POC_SYSTEM_PROMPT",
    "JavaMavenAdapter",
    "LanguageAdapter",
    "LanguageProfile",
    "PYTHON_LANGUAGE_PROFILE",
    "PYTHON_POC_PROFILE",
    "PYTHON_POC_SYSTEM_PROMPT",
    "PocProfile",
    "PythonPytestAdapter",
    "TestRunOutcome",
    "create_adapter",
]
