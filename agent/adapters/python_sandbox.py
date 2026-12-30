"""Python / pytest 沙箱：语法检查、pytest JUnit XML 解析与测试执行。"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail

_EXCLUDED_PARTS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "node_modules",
    "build",
    "dist",
}

_SYNTAX_CHECK_SCRIPT = (
    "import ast, pathlib, sys\n"
    "for path in sys.argv[1:]:\n"
    "    try:\n"
    "        ast.parse(pathlib.Path(path).read_text(encoding='utf-8'), filename=path)\n"
    "    except SyntaxError as exc:\n"
    "        line = exc.lineno or 0\n"
    "        col = exc.offset or 0\n"
    "        print(f'SYNTAX_ERROR|{path}|{line}|{col}|{exc.msg}')\n"
    "        sys.exit(1)\n"
)


def parse_pytest_junit_failures(junit_path: Path) -> list[TestFailureDetail]:
    """从 pytest --junitxml 输出中提取失败与错误测试。"""
    if not junit_path.exists():
        return []
    try:
        root = ET.parse(junit_path).getroot()
    except ET.ParseError:
        return []
    failures: list[TestFailureDetail] = []
    for case in root.iter("testcase"):
        for tag in ("failure", "error"):
            node = case.find(tag)
            if node is None:
                continue
            message = (node.get("message") or "").strip()
            body = (node.text or "").strip()
            if not message and body:
                message = body.splitlines()[0]
            failure_type = node.get("type") or ("Failure" if tag == "failure" else "Error")
            lowered = f"{message} {body}".lower()
            if tag == "error" and ("collection failure" in lowered or not case.get("name")):
                failure_type = "CollectionError"
            failures.append(
                TestFailureDetail(
                    test_class=case.get("classname") or "",
                    test_method=case.get("name") or "",
                    failure_type=failure_type,
                    message=message,
                    stack_trace=body[:4000],
                )
            )
    return failures


class PythonPytestSandbox:
    """在项目目录内执行 Python 语法检查与 pytest 测试。"""

    def __init__(
        self,
        project_dir: Path,
        timeout_seconds: int = 120,
        python_bin: str | None = None,
    ) -> None:
        self.project_dir = Path(project_dir)
        self.timeout_seconds = timeout_seconds
        self.python_bin = python_bin or sys.executable

    def _run(self, args: list[str]) -> tuple[int, str]:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        existing_pythonpath = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            f"{self.project_dir}{os.pathsep}{existing_pythonpath}" if existing_pythonpath else str(self.project_dir)
        )
        try:
            completed = subprocess.run(
                args,
                cwd=str(self.project_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return 124, f"Command timed out after {self.timeout_seconds}s: {' '.join(args)}"
        return completed.returncode, (completed.stdout or "") + (completed.stderr or "")

    def _python_files(self) -> list[Path]:
        files: list[Path] = []
        for path in self.project_dir.rglob("*.py"):
            relative_parts = path.relative_to(self.project_dir).parts
            if any(part in _EXCLUDED_PARTS for part in relative_parts):
                continue
            files.append(path)
        return sorted(files)

    def syntax_check(self) -> tuple[bool, list[CompileErrorDetail], str]:
        files = self._python_files()
        if not files:
            return True, [], "No Python source files found; syntax check skipped."
        relative_files = [str(path.relative_to(self.project_dir)) for path in files]
        returncode, output = self._run([self.python_bin, "-c", _SYNTAX_CHECK_SCRIPT, *relative_files])
        if returncode == 0:
            return True, [], output or "Python syntax check passed."
        errors: list[CompileErrorDetail] = []
        for line in output.splitlines():
            if not line.startswith("SYNTAX_ERROR|"):
                continue
            parts = line.split("|", 4)
            if len(parts) != 5:
                continue
            _, file_path, line_no, column, message = parts
            try:
                line_number = int(line_no)
            except ValueError:
                line_number = 0
            try:
                column_number = int(column)
            except ValueError:
                column_number = None
            snippet = self._source_line(file_path, line_number)
            errors.append(
                CompileErrorDetail(
                    file_path=file_path,
                    line=line_number,
                    column=column_number,
                    message=message,
                    code_snippet=snippet,
                )
            )
        if not errors:
            errors.append(
                CompileErrorDetail(
                    file_path="",
                    line=0,
                    column=None,
                    message=(output.strip().splitlines() or ["Python syntax check failed"])[-1],
                )
            )
        return False, errors, output

    def _source_line(self, relative_path: str, line_number: int) -> str:
        path = self.project_dir / relative_path
        if not path.is_file() or line_number <= 0:
            return ""
        try:
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            return ""
        if line_number <= len(lines):
            return lines[line_number - 1].strip()
        return ""

    def test_path_for(self, test_reference: str) -> Path:
        reference = test_reference.strip()
        if "::" in reference:
            reference = reference.split("::", 1)[0]
        if reference.endswith(".py") or "/" in reference or "\\" in reference:
            return (self.project_dir / reference).resolve()
        relative = Path(*reference.split(".")).with_suffix(".py")
        return (self.project_dir / relative).resolve()

    def run_test(
        self,
        test_reference: str,
        target_reference: str,
        extra_args: list[str] | None = None,
    ) -> tuple[bool, list[TestFailureDetail], CoverageStats, str]:
        test_path = self.test_path_for(test_reference)
        with tempfile.TemporaryDirectory(prefix="pytest-junit-") as tmp:
            junit_path = Path(tmp) / "junit.xml"
            command = [
                self.python_bin,
                "-m",
                "pytest",
                "-q",
                "--tb=short",
                "-p",
                "no:cacheprovider",
                f"--junitxml={junit_path}",
                str(test_path),
                *(extra_args or []),
            ]
            returncode, output = self._run(command)
            failures = parse_pytest_junit_failures(junit_path)
        if returncode == 124:
            return False, failures, CoverageStats(), output
        return returncode == 0, failures, CoverageStats(), output
