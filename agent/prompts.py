"""Prompt 构造模块：支持普通 Java 类、Spring Boot @Service（Mockito）与 @RestController（@WebMvcTest）。"""

from __future__ import annotations

from agent.models import JavaClassContext, ProjectProfile, SpringRole

SYSTEM_PROMPT = """You are a senior Java & Spring Boot engineer specializing in high-rigor JUnit 5 testing.
Your goal is to write a compilable, deterministic, high-coverage JUnit 5 test class for the target Java class.

Strict correctness rules:
1. Output ONLY valid Java code inside a single ```java ... ``` block (or raw Java source). No prose outside the code.
2. Use JUnit 5 (`org.junit.jupiter.api.Test`, `org.junit.jupiter.api.Assertions.*`, or AssertJ `assertThat`). Do NOT use JUnit 4 (`org.junit.Test`).
3. Every `@Test` method MUST exercise the target class and contain meaningful assertions (`assert*`, `assertThat`, `verify`, or MockMvc `.andExpect`).
4. NEVER write empty tests, tautological assertions (`assertTrue(true)`, `assertEquals(1, 1)`), stub-only Mockito calls without assertions/verifies, or swallow exceptions with empty `catch` blocks.
5. Only call constructors, methods, and types that actually exist in the provided target class and dependency sources. Do NOT invent methods.
6. Cover normal paths, boundary values, null/invalid arguments, and state transitions to maximize line and branch coverage.
"""


def _spring_guidance_for_context(ctx: JavaClassContext, profile: ProjectProfile | None) -> str:
    """根据 Spring Boot 角色生成精准切片测试规范，避免盲目启动 @SpringBootTest。"""
    if profile is None or not profile.is_spring_boot:
        return ""

    if ctx.spring_role == SpringRole.CONTROLLER:
        mock_ann = "@MockitoBean" if profile.spring_boot_version.startswith("3.4") else "@MockBean"
        return "\n".join(
            [
                "### Spring Boot Controller Testing Strategy",
                f"- Use `@WebMvcTest({ctx.class_name}.class)` (do NOT use `@SpringBootTest`).",
                "- Inject `@Autowired private MockMvc mockMvc;` and `@Autowired private ObjectMapper objectMapper;`.",
                f"- Mock injected service dependencies using `{mock_ann}` (in `org.springframework.boot.test.mock.mockito.MockBean` for Boot 3.3).",
                "- Verify HTTP status codes, JSON fields via `.andExpect(jsonPath(...))`, and `@Valid` 400 Bad Request handling.",
            ]
        )

    if ctx.spring_role in (SpringRole.SERVICE, SpringRole.COMPONENT):
        return "\n".join(
            [
                "### Spring Boot Service Testing Strategy",
                "- Use fast container-free unit tests with `@ExtendWith(MockitoExtension.class)` (do NOT use `@SpringBootTest`).",
                "- Mock dependencies with `@Mock` and inject into the target via `@InjectMocks`.",
                "- Stub interactions with `when(...).thenReturn(...)`, assert return values with `assertThat`/`assertEquals`, and verify mock calls with `verify(...)`.",
            ]
        )

    return ""


def build_initial_prompt(ctx: JavaClassContext, profile: ProjectProfile | None = None) -> str:
    """构造首轮测试生成提示词，附上目标类源码、关联依赖签名与 Spring Boot 分层测试策略。"""
    parts = [
        f"Target class: `{ctx.fqcn}` (role: `{ctx.spring_role.value}`)",
        f"Expected test class name: `{ctx.class_name}Test` in package `{ctx.package_name}`",
    ]
    guidance = _spring_guidance_for_context(ctx, profile)
    if guidance:
        parts.extend(["", guidance])

    parts.extend(
        [
            "",
            "### Target Source Code",
            "```java",
            ctx.source_code.strip(),
            "```",
        ]
    )
    if ctx.related_sources:
        parts.append("")
        parts.append("### Related Project Classes (for exact signatures)")
        for dep_fqcn, dep_src in ctx.related_sources.items():
            parts.extend([f"// {dep_fqcn}", "```java", dep_src.strip(), "```"])

    parts.extend(
        [
            "",
            f"Write the complete JUnit 5 test class `{ctx.class_name}Test` now.",
        ]
    )
    return "\n".join(parts)


def build_repair_prompt(
    ctx: JavaClassContext,
    previous_test_code: str,
    feedback: str,
    profile: ProjectProfile | None = None,
) -> str:
    """构造多轮自我修复提示词：把上一版代码、确定性校验报错和目标源码一起喂回给模型。"""
    parts = [
        f"Your previous `{ctx.class_name}Test` failed deterministic verification.",
        "",
        "### Verification Feedback (Fix ALL issues below)",
        feedback.strip(),
    ]
    guidance = _spring_guidance_for_context(ctx, profile)
    if guidance:
        parts.extend(["", guidance])

    parts.extend(
        [
            "",
            "### Previous Test Code",
            "```java",
            previous_test_code.strip(),
            "```",
            "",
            "### Target Class Source (Reference for exact signatures and behavior)",
            "```java",
            ctx.source_code.strip(),
            "```",
            "",
            f"Return the corrected, complete `{ctx.class_name}Test.java` file.",
        ]
    )
    return "\n".join(parts)
