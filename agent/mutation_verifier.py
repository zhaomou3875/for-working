"""轻量级变异测试验证器：向 Java 源码注入受控 Bug，检验 AI 生成的测试是否真能抓错。"""

from __future__ import annotations

import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from agent.maven_sandbox import MavenSandbox
from agent.models import JavaClassContext, MutationResult

# 确定性单行变异算子表：(描述, 匹配正则, 替换内容)
MUTATION_RULES: list[tuple[str, str, str]] = [
    ("Flip `return true;` to `return false;`", r"\breturn\s+true\s*;", "return false;"),
    ("Flip `return false;` to `return true;`", r"\breturn\s+false\s*;", "return true;"),
    ("Flip `==` to `!=`", r"(?<![!<>=])==(?!=)", "!="),
    ("Flip `!=` to `==`", r"!=", "=="),
    ("Flip `>=` to `<`", r">=", "<"),
    ("Flip `<=` to `>`", r"<=", ">"),
    ("Flip ` > ` to ` <= `", r"(?<=\s)>(?=\s)", "<="),
    ("Flip ` < ` to ` >= `", r"(?<=\s)<(?=\s)", ">="),
    ("Flip ` + ` to ` - `", r"(?<=\s)\+(?=\s)", "-"),
    ("Flip ` - ` to ` + `", r"(?<=\s)-(?=\s)", "+"),
    ("Flip `HttpStatus.CREATED` to `HttpStatus.OK`", r"\bHttpStatus\.CREATED\b", "HttpStatus.OK"),
]


@dataclass
class SourceMutant:
    """单个源码变异体定义。"""

    line_number: int
    description: str
    mutated_source: str


def generate_mutants(source_code: str, max_mutants: int = 6) -> list[SourceMutant]:
    """在 Java 方法体内生成单行变异体，自动避开注释、package/import、注解与字符串拼接行。"""
    lines = source_code.splitlines()
    mutants: list[SourceMutant] = []
    in_block_comment = False
    brace_depth = 0

    for idx, line in enumerate(lines):
        stripped = line.strip()
        if "/*" in stripped:
            in_block_comment = True
        if in_block_comment:
            if "*/" in stripped:
                in_block_comment = False
            continue
        if stripped.startswith("//") or stripped.startswith("package ") or stripped.startswith("import "):
            continue
        if stripped.startswith("@"):
            continue

        # brace_depth >= 2 大致对应已进入类内部的方法体作用域；同时跳过含字符串和 Lambda 箭头的行
        brace_depth += line.count("{") - line.count("}")
        if brace_depth < 2:
            continue
        if '"' in line or "->" in line:
            continue

        for desc, pattern, replacement in MUTATION_RULES:
            new_line, count = re.subn(pattern, replacement, line, count=1)
            if count > 0 and new_line != line:
                mutated_lines = lines.copy()
                mutated_lines[idx] = new_line
                mutants.append(
                    SourceMutant(
                        line_number=idx + 1,
                        description=f"Line {idx + 1}: {desc} (`{stripped}` -> `{new_line.strip()}`)",
                        mutated_source="\n".join(mutated_lines) + "\n",
                    )
                )
                break

        if len(mutants) >= max_mutants:
            break

    return mutants


def _copy_project_for_mutation(project_dir: Path, sandbox_root: Path) -> Path:
    """仅复制 pom.xml 和 src/ 到临时沙箱目录，避免破坏原项目源码或引入 target 脏状态。"""
    dest = sandbox_root / "repo"
    dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(project_dir / "pom.xml", dest / "pom.xml")
    src_dir = project_dir / "src"
    if src_dir.exists():
        shutil.copytree(src_dir, dest / "src")
    return dest


def run_mutation_verification(
    project_dir: Path,
    ctx: JavaClassContext,
    test_code: str,
    max_mutants: int = 6,
    timeout_seconds: int = 120,
) -> MutationResult:
    """在隔离副本中运行变异测试，验证生成的单元测试是否具备真实的缺陷检出能力。"""
    candidates = generate_mutants(ctx.source_code, max_mutants=max_mutants)
    if not candidates:
        return MutationResult(total_mutants=0, killed_mutants=0)

    rel_source = ctx.source_path.relative_to(project_dir)
    rel_test = ctx.test_path.relative_to(project_dir)

    with tempfile.TemporaryDirectory(prefix="java_mut_") as tmp_dir:
        mut_repo = _copy_project_for_mutation(project_dir, Path(tmp_dir))
        mut_test_file = mut_repo / rel_test
        mut_test_file.parent.mkdir(parents=True, exist_ok=True)
        mut_test_file.write_text(test_code, encoding="utf-8")

        mut_source_file = mut_repo / rel_source
        # 开启 offline=True（Maven -o）并在单次 mvn test 中同时完成编译与运行，减少 JVM 启动次数
        sandbox = MavenSandbox(mut_repo, timeout_seconds=timeout_seconds, offline=True)
        test_fqcn = f"{ctx.package_name}.{ctx.class_name}Test" if ctx.package_name else f"{ctx.class_name}Test"

        viable = 0
        killed = 0
        survived: list[str] = []

        for mutant in candidates:
            mut_source_file.write_text(mutant.mutated_source, encoding="utf-8")
            rc, output = sandbox._run_mvn(["test", f"-Dtest={test_fqcn}", "-DfailIfNoTests=true"])
            if rc != 0 and "COMPILATION ERROR" in output:
                # 变异后无法通过 Java 类型检查属于无效变异体，不计入分母
                continue

            viable += 1
            if rc != 0:
                killed += 1
            else:
                survived.append(mutant.description)

        return MutationResult(
            total_mutants=viable,
            killed_mutants=killed,
            survived_descriptions=survived,
        )
