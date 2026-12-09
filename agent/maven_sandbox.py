"""Maven 沙箱模块：在子进程中执行编译与测试，并解析 javac、Surefire 与 JaCoCo 结果。"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

from agent.models import CompileErrorDetail, CoverageStats, TestFailureDetail

# 兼容两种常见 javac 报错格式（带列号的 Maven 样式 / 不带列号的简化样式），并支持 Windows 盘符路径
JAVAC_ERROR_RE = re.compile(
    r"^\[ERROR\]\s+/?((?:[A-Za-z]:)?[^:\[\]\r\n]+\.java):\[(\d+),(\d+)\]\s*(.+)$"
)
JAVAC_ERROR_SIMPLE_RE = re.compile(
    r"^\[ERROR\]\s+/?((?:[A-Za-z]:)?[^:\[\]\r\n]+\.java):(\d+):\s*(?:error:\s*)?(.+)$"
)


def resolve_mvn_executable() -> str:
    """跨平台查找 Maven 可执行文件（Windows 下优先使用 mvn.cmd / mvn.bat）。"""
    for candidate in ("mvn.cmd", "mvn.bat", "mvn"):
        found = shutil.which(candidate)
        if found:
            return found
    raise FileNotFoundError("Maven executable (`mvn` / `mvn.cmd`) not found in PATH.")


def parse_javac_errors(maven_output: str, project_dir: Path | None = None) -> list[CompileErrorDetail]:
    """从 Maven 日志中提取结构化 javac 编译错误（含行号、符号详情与出错代码行）。"""
    lines = maven_output.splitlines()
    errors: list[CompileErrorDetail] = []
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        match = JAVAC_ERROR_RE.match(line)
        col: int | None = None
        if match:
            file_path, line_no_s, col_s, message = match.groups()
            col = int(col_s)
        else:
            simple_match = JAVAC_ERROR_SIMPLE_RE.match(line)
            if not simple_match:
                i += 1
                continue
            file_path, line_no_s, message = simple_match.groups()

        line_no = int(line_no_s)
        detail_lines = [message.strip()]
        # 向下吸收紧随其后的 symbol / location 等补充说明行，帮助模型精准定位缺失方法或类型不匹配
        j = i + 1
        while j < len(lines):
            nxt = lines[j].strip()
            if nxt.startswith("[ERROR]") and not JAVAC_ERROR_RE.match(nxt) and not JAVAC_ERROR_SIMPLE_RE.match(nxt):
                cleaned = nxt[len("[ERROR]") :].strip()
                if cleaned and not cleaned.startswith("->") and not cleaned.startswith("Re-run Maven"):
                    if any(
                        cleaned.startswith(prefix)
                        for prefix in ("symbol:", "location:", "required:", "found:", "reason:")
                    ):
                        detail_lines.append(cleaned)
                j += 1
            else:
                break

        code_snippet = _read_source_line(file_path, line_no, project_dir)
        errors.append(
            CompileErrorDetail(
                file_path=file_path,
                line=line_no,
                column=col,
                message=" | ".join(detail_lines),
                code_snippet=code_snippet,
            )
        )
        i = j

    return errors


def _read_source_line(file_path: str, line_no: int, project_dir: Path | None) -> str:
    """根据文件路径与行号回读出错的那一行源码，附在反馈里减少大模型二次猜测。"""
    candidates = [Path(file_path)]
    if project_dir is not None and not Path(file_path).is_absolute():
        candidates.append(project_dir / file_path)
    for cand in candidates:
        if cand.exists() and cand.is_file():
            file_lines = cand.read_text(encoding="utf-8", errors="replace").splitlines()
            if 1 <= line_no <= len(file_lines):
                return file_lines[line_no - 1].strip()
    return ""


def parse_surefire_failures(surefire_dir: Path, test_class_filter: str | None = None) -> list[TestFailureDetail]:
    """解析 Surefire 生成的 TEST-*.xml，抽取 JUnit 断言失败与运行时异常堆栈。"""
    if not surefire_dir.exists():
        return []

    failures: list[TestFailureDetail] = []
    for xml_file in sorted(surefire_dir.glob("TEST-*.xml")):
        if test_class_filter and test_class_filter not in xml_file.name:
            continue
        try:
            root = ET.parse(xml_file).getroot()
        except ET.ParseError:
            continue

        for testcase in root.findall("testcase"):
            cls_name = testcase.attrib.get("classname", "")
            method_name = testcase.attrib.get("name", "")
            for tag in ("failure", "error"):
                elem = testcase.find(tag)
                if elem is not None:
                    failure_type = elem.attrib.get("type", tag)
                    message = elem.attrib.get("message", "") or (elem.text or "").splitlines()[0] if elem.text else ""
                    # 只截取前 8 行堆栈，既保留关键行号又避免冗余堆栈撑爆上下文
                    trace_lines = (elem.text or "").strip().splitlines()[:8]
                    failures.append(
                        TestFailureDetail(
                            test_class=cls_name,
                            test_method=method_name,
                            failure_type=failure_type,
                            message=message.strip(),
                            stack_trace="\n".join(trace_lines),
                        )
                    )
    return failures


def parse_jacoco_coverage(jacoco_xml: Path, target_fqcn: str | None = None) -> CoverageStats:
    """解析 JaCoCo XML 报告，支持返回全项目整体覆盖率或单个类（含内部类）覆盖率。"""
    if not jacoco_xml.exists():
        return CoverageStats()

    try:
        root = ET.parse(jacoco_xml).getroot()
    except ET.ParseError:
        return CoverageStats()

    if target_fqcn is None:
        return _extract_counters(root)

    target_internal = target_fqcn.replace(".", "/")
    # 将主类与静态内部类（如 OrderPricingService$Coupon）合并统计，避免低估真实覆盖率
    agg = CoverageStats()
    matched = False
    for pkg in root.findall("package"):
        for cls_elem in pkg.findall("class"):
            cls_name = cls_elem.attrib.get("name", "")
            if cls_name == target_internal or cls_name.startswith(f"{target_internal}$"):
                matched = True
                part = _extract_counters(cls_elem)
                agg.line_covered += part.line_covered
                agg.line_missed += part.line_missed
                agg.branch_covered += part.branch_covered
                agg.branch_missed += part.branch_missed
    return agg if matched else CoverageStats()


def _extract_counters(node: ET.Element) -> CoverageStats:
    """从 XML 节点中抽取 LINE 和 BRANCH 两类计数器。"""
    stats = CoverageStats()
    for counter in node.findall("counter"):
        ctype = counter.attrib.get("type", "")
        covered = int(counter.attrib.get("covered", "0"))
        missed = int(counter.attrib.get("missed", "0"))
        if ctype == "LINE":
            stats.line_covered = covered
            stats.line_missed = missed
        elif ctype == "BRANCH":
            stats.branch_covered = covered
            stats.branch_missed = missed
    return stats


class MavenSandbox:
    """隔离执行 Maven 编译、JUnit 测试与 JaCoCo 覆盖率采集的沙箱封装。"""

    def __init__(self, project_dir: Path, timeout_seconds: int = 120, offline: bool = False) -> None:
        self.project_dir = project_dir
        self.timeout_seconds = timeout_seconds
        self.offline = offline
        self.mvn_bin = resolve_mvn_executable()

    def _run_mvn(self, goals: list[str]) -> tuple[int, str]:
        """以批处理无颜色模式执行 Maven 命令，统一 UTF-8 编码并施加超时保护。"""
        cmd = [self.mvn_bin, "-B", "-Dstyle.color=never"]
        if self.offline:
            cmd.append("-o")
        cmd.extend(goals)

        env = os.environ.copy()
        existing_opts = env.get("MAVEN_OPTS", "").strip()
        env["MAVEN_OPTS"] = (
            existing_opts + " -Dfile.encoding=UTF-8 -Duser.language=en -Duser.country=US"
        ).strip()

        try:
            proc = subprocess.run(
                cmd,
                cwd=str(self.project_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout_seconds,
                env=env,
            )
            combined = "\n".join(part for part in (proc.stdout, proc.stderr) if part)
            return proc.returncode, combined
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            return 124, f"Maven command timed out after {self.timeout_seconds}s.\n{out}"

    def measure_coverage(self, target_fqcn: str | None = None) -> CoverageStats:
        """运行全量测试并读取最新 JaCoCo 覆盖率（运行前清除旧产物防止读到历史缓存）。"""
        jacoco_exec = self.project_dir / "target" / "jacoco.exec"
        jacoco_xml = self.project_dir / "target" / "site" / "jacoco" / "jacoco.xml"
        if jacoco_exec.exists():
            jacoco_exec.unlink()
        if jacoco_xml.exists():
            jacoco_xml.unlink()

        self._run_mvn(["test"])
        return parse_jacoco_coverage(jacoco_xml, target_fqcn=target_fqcn)

    def test_compile(self) -> tuple[bool, list[CompileErrorDetail], str]:
        """仅执行编译阶段检查（test-compile），快速拦截方法签名或类型错误。"""
        rc, output = self._run_mvn(["test-compile"])
        if rc == 0:
            return True, [], output
        errors = parse_javac_errors(output, project_dir=self.project_dir)
        return False, errors, output

    def run_test_class(
        self,
        test_fqcn: str,
        target_fqcn: str,
        extra_args: list[str] | None = None,
    ) -> tuple[bool, list[TestFailureDetail], CoverageStats, str]:
        """只运行指定的单个测试类，收集 Surefire 失败信息与目标类最新 JaCoCo 覆盖率。"""
        jacoco_exec = self.project_dir / "target" / "jacoco.exec"
        jacoco_xml = self.project_dir / "target" / "site" / "jacoco" / "jacoco.xml"
        if jacoco_exec.exists():
            jacoco_exec.unlink()
        if jacoco_xml.exists():
            jacoco_xml.unlink()

        goals = ["test", f"-Dtest={test_fqcn}", "-DfailIfNoTests=true"]
        if extra_args:
            goals.extend(extra_args)
        rc, output = self._run_mvn(goals)
        surefire_dir = self.project_dir / "target" / "surefire-reports"
        failures = parse_surefire_failures(surefire_dir, test_class_filter=test_fqcn)
        coverage = parse_jacoco_coverage(jacoco_xml, target_fqcn=target_fqcn)
        return rc == 0 and not failures, failures, coverage, output
