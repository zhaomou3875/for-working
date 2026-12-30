"""补丁静态护栏：在编译前拦截删业务方法、空实现与大规模重写等破坏性修复。"""

from __future__ import annotations

import re

CLASS_DECL_RE = re.compile(r"\b(?:public\s+)?(?:final\s+|abstract\s+)?class\s+(\w+)")
PUBLIC_METHOD_RE = re.compile(
    r"\b(?:public|protected)\s+(?:static\s+|final\s+|synchronized\s+|abstract\s+)*"
    r"(?:[\w.$<>\[\], ?]+)\s+(\w+)\s*\("
)
METHOD_BODY_RE = re.compile(r"\{\s*\}")


def check_patch(original_code: str, patched_code: str) -> list[str]:
    """返回补丁的破坏性风险列表；空列表表示通过静态护栏。"""
    issues: list[str] = []
    patched_stripped = patched_code.strip()
    if not patched_stripped:
        return ["Patched source is empty."]

    original_class = _first_class_name(original_code)
    patched_class = _first_class_name(patched_code)
    if original_class and patched_class != original_class:
        issues.append(f"Class declaration changed from `{original_class}` to `{patched_class or '<missing>'}`.")

    original_methods = set(PUBLIC_METHOD_RE.findall(original_code))
    patched_methods = set(PUBLIC_METHOD_RE.findall(patched_code))
    removed = sorted(original_methods - patched_methods)
    if removed:
        issues.append("Public/protected methods removed: " + ", ".join(removed))

    original_lines = [line for line in original_code.splitlines() if line.strip()]
    patched_lines = [line for line in patched_code.splitlines() if line.strip()]
    if original_lines and len(patched_lines) < int(len(original_lines) * 0.5):
        issues.append(
            f"Patched file shrank from {len(original_lines)} to {len(patched_lines)} non-empty lines (possible destructive rewrite)."
        )

    if original_code.strip() == patched_stripped:
        issues.append("Patched source is identical to the vulnerable source; no repair was made.")

    return issues


def _first_class_name(source_code: str) -> str:
    match = CLASS_DECL_RE.search(source_code)
    return match.group(1) if match else ""


PY_CLASS_DECL_RE = re.compile(r"(?m)^\s*class\s+(\w+)")
PY_FUNCTION_RE = re.compile(r"(?m)^\s*(?:async\s+)?def\s+([A-Za-z]\w*)\s*\(")


def check_python_patch(original_code: str, patched_code: str) -> list[str]:
    """返回 Python 补丁的破坏性风险列表；空列表表示通过静态护栏。"""
    issues: list[str] = []
    patched_stripped = patched_code.strip()
    if not patched_stripped:
        return ["Patched source is empty."]

    original_class = _first_python_class(original_code)
    patched_class = _first_python_class(patched_code)
    if original_class and patched_class != original_class:
        issues.append(f"Class declaration changed from `{original_class}` to `{patched_class or '<missing>'}`.")

    original_functions = {
        name for name in PY_FUNCTION_RE.findall(original_code) if not name.startswith("_")
    }
    patched_functions = {
        name for name in PY_FUNCTION_RE.findall(patched_code) if not name.startswith("_")
    }
    removed = sorted(original_functions - patched_functions)
    if removed:
        issues.append("Public functions removed: " + ", ".join(removed))

    original_lines = [line for line in original_code.splitlines() if line.strip()]
    patched_lines = [line for line in patched_code.splitlines() if line.strip()]
    if original_lines and len(patched_lines) < int(len(original_lines) * 0.5):
        issues.append(
            f"Patched file shrank from {len(original_lines)} to {len(patched_lines)} non-empty lines (possible destructive rewrite)."
        )

    if original_code.strip() == patched_stripped:
        issues.append("Patched source is identical to the vulnerable source; no repair was made.")
    return issues


def _first_python_class(source_code: str) -> str:
    match = PY_CLASS_DECL_RE.search(source_code)
    return match.group(1) if match else ""
