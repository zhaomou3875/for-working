"""静态防“假通过”检查器：支持 JUnit 5、AssertJ、Mockito verify 与 Spring MockMvc .andExpect。"""

from __future__ import annotations

import re

from agent.models import SpringRole, StaticCheckResult

TEST_ANNOTATION_RE = re.compile(r"@(?:Test|ParameterizedTest)\b")
JUNIT4_IMPORT_RE = re.compile(r"^\s*import\s+org\.junit\.Test\s*;", re.MULTILINE)
# 支持 JUnit 5 assert*、AssertJ assertThat*、Mockito verify* 以及 MockMvc .andExpect*
ASSERTION_RE = re.compile(
    r"(?:"
    r"\b(?:Assertions\.)?(?:assert(?:Equals|NotEquals|True|False|Null|NotNull|"
    r"Throws|DoesNotThrow|All|IterableEquals|ArrayEquals|Same|NotSame|Timeout)|fail)\s*\("
    r"|\bassertThat(?:ThrownBy|Code|NoException)?\s*\("
    r"|\b(?:Mockito\.)?verify(?:NoInteractions|NoMoreInteractions)?\s*\("
    r"|\.\s*andExpect(?:All)?\s*\("
    r")"
)
MOCKITO_STUB_RE = re.compile(r"\b(?:when|given)\s*\(")
SPRING_BOOT_TEST_RE = re.compile(r"@SpringBootTest\b")
TAUTOLOGY_BOOL_RE = re.compile(
    r"(?:\bassert(?:True\s*\(\s*true\s*\)|False\s*\(\s*false\s*\))"
    r"|\bassertThat\s*\(\s*(?:true\s*\)\s*\.\s*isTrue|false\s*\)\s*\.\s*isFalse)\s*\(\s*\))"
)
TAUTOLOGY_EQ_RE = re.compile(
    r"\bassertEquals\s*\(\s*(\d+|\"[^\"]*\"|'[^']*'|[a-zA-Z_]\w*)\s*,\s*\1\s*\)"
)
TAUTOLOGY_ASSERTJ_EQ_RE = re.compile(
    r"\bassertThat\s*\(\s*(\d+|\"[^\"]*\"|'[^']*'|[a-zA-Z_]\w*)\s*\)\s*\.\s*isEqualTo\s*\(\s*\1\s*\)"
)
TAUTOLOGY_NOT_NULL_LITERAL_RE = re.compile(r'\bassertNotNull\s*\(\s*"[^"]*"\s*\)')
EMPTY_CATCH_RE = re.compile(r"catch\s*\([^)]+\)\s*\{\s*\}")
METHOD_START_RE = re.compile(r"@(?:Test|ParameterizedTest)\b[^{]*\{")


def _strip_comments(code: str) -> str:
    """移除 // 和 /* ... */ 注释但保留字符串字面量，防止注释里的示例代码误触发正则。"""
    result: list[str] = []
    i = 0
    n = len(code)
    in_string = False
    in_char = False
    while i < n:
        ch = code[i]
        nxt = code[i + 1] if i + 1 < n else ""
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
        elif in_char:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == "'":
                in_char = False
            i += 1
        elif ch == '"':
            in_string = True
            result.append(ch)
            i += 1
        elif ch == "'":
            in_char = True
            result.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            while i < n and code[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (code[i] == "*" and code[i + 1] == "/"):
                i += 1
            i += 2
        else:
            result.append(ch)
            i += 1
    return "".join(result)


def _extract_method_bodies(clean_code: str) -> list[str]:
    """基于花括号深度匹配提取每个 @Test / @ParameterizedTest 方法体。"""
    bodies: list[str] = []
    for match in METHOD_START_RE.finditer(clean_code):
        idx = match.end() - 1
        depth = 0
        in_string = False
        in_char = False
        start = idx + 1
        while idx < len(clean_code):
            ch = clean_code[idx]
            if in_string:
                if ch == "\\":
                    idx += 2
                    continue
                if ch == '"':
                    in_string = False
            elif in_char:
                if ch == "\\":
                    idx += 2
                    continue
                if ch == "'":
                    in_char = False
            elif ch == '"':
                in_string = True
            elif ch == "'":
                in_char = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    bodies.append(clean_code[start:idx])
                    break
            idx += 1
    return bodies


def check_test_quality(
    test_code: str,
    target_class_name: str,
    spring_role: SpringRole = SpringRole.PLAIN,
    prefer_slice_tests: bool = True,
) -> StaticCheckResult:
    """在调用 Maven 编译前执行静态质量门禁，拦截敷衍测试与 Spring Boot 滥用全容器反模式。"""
    issues: list[str] = []
    clean_code = _strip_comments(test_code)

    if JUNIT4_IMPORT_RE.search(clean_code):
        issues.append("Uses JUnit 4 (`org.junit.Test`) instead of JUnit 5 (`org.junit.jupiter.api.Test`).")

    if not re.search(rf"\b{re.escape(target_class_name)}\b", clean_code):
        issues.append(f"Test file does not reference target class `{target_class_name}`.")

    # 对 @Service / @RestController 强制优先使用轻量切片或 Mockito，防止无意义拉起完整 Spring 上下文
    if prefer_slice_tests and SPRING_BOOT_TEST_RE.search(clean_code):
        if spring_role == SpringRole.SERVICE:
            issues.append(
                "Avoid `@SpringBootTest` for `@Service` unit tests; use `@ExtendWith(MockitoExtension.class)` with `@Mock`/`@InjectMocks`."
            )
        elif spring_role == SpringRole.CONTROLLER:
            issues.append(
                f"Avoid `@SpringBootTest` for `@RestController` tests; use `@WebMvcTest({target_class_name}.class)` with `MockMvc`."
            )

    bodies = _extract_method_bodies(clean_code)
    test_method_count = len(TEST_ANNOTATION_RE.findall(clean_code))
    if test_method_count == 0 or not bodies:
        issues.append("No `@Test` methods found.")
        return StaticCheckResult(passed=False, issues=issues, test_method_count=0, assertion_count=0)

    total_assertions = len(ASSERTION_RE.findall(clean_code))
    if total_assertions == 0:
        issues.append(
            "No assertions or verifications (`assert*`, `assertThat`, `verify`, or `.andExpect`) found in test class."
        )

    for idx, body in enumerate(bodies, start=1):
        stripped_body = body.strip()
        if not stripped_body:
            issues.append(f"Test method #{idx} has an empty body.")
            continue
        method_assertions = len(ASSERTION_RE.findall(stripped_body))
        if method_assertions == 0:
            if MOCKITO_STUB_RE.search(stripped_body):
                issues.append(
                    f"Test method #{idx} only stubs Mockito `when/given` without any assertion or `verify(...)`."
                )
            else:
                issues.append(f"Test method #{idx} contains zero assertions (potential fake-pass test).")

    if TAUTOLOGY_BOOL_RE.search(clean_code):
        issues.append("Detected tautological boolean assertion (`assertTrue(true)` or `assertFalse(false)`).")

    if TAUTOLOGY_EQ_RE.search(clean_code) or TAUTOLOGY_ASSERTJ_EQ_RE.search(clean_code):
        issues.append("Detected tautological equality assertion comparing identical literal/variable.")

    if TAUTOLOGY_NOT_NULL_LITERAL_RE.search(clean_code):
        issues.append("Detected meaningless `assertNotNull` on a string literal.")

    if EMPTY_CATCH_RE.search(clean_code):
        issues.append("Detected empty `catch` block swallowing exceptions without `fail(...)` or assertion.")

    return StaticCheckResult(
        passed=len(issues) == 0,
        issues=issues,
        test_method_count=test_method_count,
        assertion_count=total_assertions,
    )
