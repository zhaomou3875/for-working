"""Semgrep 复扫适配器：调用真实 Semgrep CLI 并把 SARIF 结果归一化为 ScanFinding。"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from pathlib import Path

from agent.vuln.models import ScanFinding
from agent.vuln.sarif_parser import parse_sarif

DEFAULT_SEMGREP_RULES = Path(__file__).resolve().parents[2] / "templates" / "semgrep_rules.yml"


class SemgrepUnavailableError(RuntimeError):
    """Semgrep CLI 未安装时给出可操作的错误信息。"""


class SemgrepScanner:
    """真实 Semgrep 引擎适配器，适用于需要“真实 SAST 复扫”的验证场景。"""

    def __init__(
        self,
        project_dir: Path,
        config_path: Path | None = None,
        timeout_seconds: int = 120,
        semgrep_bin: str | None = None,
    ) -> None:
        self.project_dir = project_dir
        self.config_path = (config_path or DEFAULT_SEMGREP_RULES).resolve()
        self.timeout_seconds = timeout_seconds
        self.semgrep_bin = semgrep_bin or shutil.which("semgrep")
        if not self.semgrep_bin:
            raise SemgrepUnavailableError(
                "Semgrep executable not found in PATH. Install it with "
                "`python -m pip install semgrep` or use `--rescan-engine builtin`."
            )
        if not self.config_path.exists():
            raise FileNotFoundError(f"Semgrep config not found: {self.config_path}")

    def scan_file(self, source_path: Path) -> list[ScanFinding]:
        """对单个 Java 源文件执行 Semgrep，并只返回该文件的归一化命中。"""
        source_path = source_path.resolve()
        if not source_path.exists():
            raise FileNotFoundError(f"Source file not found: {source_path}")

        with tempfile.TemporaryDirectory(prefix="vuln-semgrep-") as tmp:
            sarif_path = Path(tmp) / "semgrep.sarif"
            command = [
                self.semgrep_bin,
                "scan",
                "--config",
                str(self.config_path),
                "--sarif",
                "--output",
                str(sarif_path),
                "--quiet",
                "--metrics=off",
                "--disable-version-check",
                str(source_path),
            ]
            try:
                completed = subprocess.run(
                    command,
                    cwd=str(self.project_dir),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout_seconds,
                )
            except subprocess.TimeoutExpired as exc:
                raise RuntimeError(f"Semgrep scan timed out after {self.timeout_seconds}s") from exc

            if not sarif_path.exists():
                if completed.returncode in (0, 1):
                    return []
                detail = (completed.stdout or "") + (completed.stderr or "")
                raise RuntimeError(f"Semgrep failed with exit code {completed.returncode}: {detail[-1000:]}")

            findings: list[ScanFinding] = []
            for alert in parse_sarif(sarif_path, project_dir=self.project_dir):
                if alert.file_path and Path(alert.file_path).name != source_path.name:
                    continue
                findings.append(
                    ScanFinding(
                        rule_id=alert.rule_id,
                        cwe=alert.cwe,
                        line=alert.line,
                        message=alert.message,
                        evidence=alert.code_snippet,
                    )
                )
            return sorted(findings, key=lambda item: (item.line, item.rule_id))
