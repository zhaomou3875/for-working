"""闭环总控模块：编排“Spring 上下文识别 → 生成 → 静态检查 → 编译 → 测试 → 变异校验 → 自我修复”流水线。"""

from __future__ import annotations

import time

from agent.anti_fake_pass import check_test_quality
from agent.config import AgentConfig
from agent.java_context import discover_java_classes, inspect_project_profile
from agent.llm_client import LLMClient, MockLLMClient, OpenAICompatibleClient
from agent.maven_sandbox import MavenSandbox
from agent.models import (
    AttemptTrace,
    CompileErrorDetail,
    CoverageStats,
    FileEvalResult,
    JavaClassContext,
    MutationResult,
    ProjectProfile,
    TestFailureDetail,
    VerificationStage,
)
from agent.mutation_verifier import run_mutation_verification
from agent.prompts import SYSTEM_PROMPT, build_initial_prompt, build_repair_prompt


def _compute_cost_usd(config: AgentConfig, prompt_tokens: int, completion_tokens: int) -> float:
    """按配置的百万 Token 单价估算单次调用费用。"""
    in_cost = (prompt_tokens / 1_000_000) * config.input_price_per_1m_usd
    out_cost = (completion_tokens / 1_000_000) * config.output_price_per_1m_usd
    return round(in_cost + out_cost, 6)


def _format_compile_feedback(errors: list[CompileErrorDetail], raw_output: str) -> str:
    """将结构化 javac 报错格式化为可喂回模型的修复指令。"""
    if not errors:
        tail = "\n".join(raw_output.splitlines()[-25:])
        return f"Compilation failed (`mvn test-compile`). Raw tail:\n{tail}"

    lines = ["Compilation failed (`mvn test-compile`). Fix these exact javac errors:"]
    for err in errors[:10]:
        loc = f"Line {err.line}" + (f", Col {err.column}" if err.column else "")
        lines.append(f"- {loc}: {err.message}")
        if err.code_snippet:
            lines.append(f"  Code: `{err.code_snippet}`")
    return "\n".join(lines)


def _format_test_failure_feedback(failures: list[TestFailureDetail], raw_output: str) -> str:
    """将 Surefire 断言失败与关键堆栈格式化为修复反馈。"""
    if not failures:
        tail = "\n".join(raw_output.splitlines()[-25:])
        return f"JUnit execution failed (`mvn test`). Raw tail:\n{tail}"

    lines = ["JUnit test execution failed (`mvn test`). Fix these assertion/runtime failures:"]
    for fail in failures[:10]:
        lines.append(f"- {fail.test_method} [{fail.failure_type}]: {fail.message}")
        if fail.stack_trace:
            lines.append("  Trace: " + fail.stack_trace.splitlines()[0])
    return "\n".join(lines)


def _format_mutation_feedback(mut_result: MutationResult) -> str:
    """当变异体全部存活（0 击杀）时，提示模型测试断言过于薄弱并指出未被捕获的变异位置。"""
    lines = [
        "Tests passed `mvn test`, but failed mutation verification (0 mutants killed — potential weak/fake-pass tests).",
        "Surviving mutants (your assertions did not catch these injected bugs):",
    ]
    for desc in mut_result.survived_descriptions[:5]:
        lines.append(f"- {desc}")
    lines.append("Add strict assertions that fail when the target logic is mutated.")
    return "\n".join(lines)


class VerificationOrchestrator:
    """负责驱动多类闭环验证、记录每轮 Trace 并保证失败时仓库状态可回滚。"""

    def __init__(self, config: AgentConfig, llm_client: LLMClient | None = None) -> None:
        self.config = config
        self.sandbox = MavenSandbox(
            project_dir=config.project_dir,
            timeout_seconds=config.maven_timeout_seconds,
        )
        self.profile: ProjectProfile = inspect_project_profile(config.project_dir)
        if llm_client is not None:
            self.llm = llm_client
        elif config.use_mock:
            self.llm = MockLLMClient()
        else:
            self.llm = OpenAICompatibleClient(config)

    def run(self, class_filter: str | None = None) -> tuple[list[FileEvalResult], CoverageStats, CoverageStats]:
        """遍历发现的 Java 类，对比执行前后的项目整体覆盖率提升。"""
        contexts = discover_java_classes(
            self.config.project_dir,
            class_filter=class_filter,
            exclude_package_prefixes=self.config.exclude_package_prefixes,
        )
        if not contexts:
            raise ValueError(f"No Java classes matched filter `{class_filter}` in {self.config.project_dir}")

        baseline_project_cov = self.sandbox.measure_coverage()
        results: list[FileEvalResult] = []

        for ctx in contexts:
            res = self._verify_single_class(ctx)
            results.append(res)

        final_project_cov = self.sandbox.measure_coverage()
        return results, baseline_project_cov, final_project_cov

    def _verify_single_class(self, ctx: JavaClassContext) -> FileEvalResult:
        """针对单个 Java 类执行最多 max_retries 轮闭环生成与 4 道关卡校验。"""
        baseline_cls_cov = self.sandbox.measure_coverage(target_fqcn=ctx.fqcn)
        had_existing_test = ctx.test_path.exists()
        backup_test_code = ctx.test_path.read_text(encoding="utf-8") if had_existing_test else None

        test_fqcn = f"{ctx.package_name}.{ctx.class_name}Test" if ctx.package_name else f"{ctx.class_name}Test"
        traces: list[AttemptTrace] = []
        prompt = build_initial_prompt(ctx, profile=self.profile)
        previous_code = ""
        final_cov = baseline_cls_cov
        final_mut_score: float | None = None
        final_stage = VerificationStage.STATIC_CHECK
        passed_overall = False

        for attempt in range(1, self.config.max_retries + 1):
            t0 = time.perf_counter()
            try:
                llm_resp = self.llm.generate(
                    system_prompt=SYSTEM_PROMPT,
                    user_prompt=prompt,
                    attempt=attempt,
                    target_class=ctx.class_name,
                )
            except Exception as exc:
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                traces.append(
                    AttemptTrace(
                        attempt=attempt,
                        stage_reached=VerificationStage.LLM_ERROR,
                        passed=False,
                        duration_ms=elapsed_ms,
                        raw_error=str(exc),
                    )
                )
                final_stage = VerificationStage.LLM_ERROR
                break

            candidate_code = llm_resp.code
            previous_code = candidate_code
            cost = _compute_cost_usd(self.config, llm_resp.prompt_tokens, llm_resp.completion_tokens)

            # 第 1 关：静态防“假通过”及 Spring 切片规范检查
            static_res = check_test_quality(
                candidate_code,
                ctx.class_name,
                spring_role=ctx.spring_role,
                prefer_slice_tests=self.profile.is_spring_boot and self.profile.has_mockito,
            )
            if not static_res.passed:
                feedback = "Static anti-fake-pass check failed:\n" + "\n".join(f"- {i}" for i in static_res.issues)
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                traces.append(
                    AttemptTrace(
                        attempt=attempt,
                        stage_reached=VerificationStage.STATIC_CHECK,
                        passed=False,
                        duration_ms=elapsed_ms,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        static_issues=static_res.issues,
                        feedback_sent=feedback,
                    )
                )
                final_stage = VerificationStage.STATIC_CHECK
                prompt = build_repair_prompt(ctx, previous_code, feedback, profile=self.profile)
                continue

            ctx.test_path.parent.mkdir(parents=True, exist_ok=True)
            ctx.test_path.write_text(candidate_code, encoding="utf-8")

            # 第 2 关：Maven 编译检查（javac）
            compiled, compile_errors, compile_raw = self.sandbox.test_compile()
            if not compiled:
                feedback = _format_compile_feedback(compile_errors, compile_raw)
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                traces.append(
                    AttemptTrace(
                        attempt=attempt,
                        stage_reached=VerificationStage.COMPILE,
                        passed=False,
                        duration_ms=elapsed_ms,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        compile_errors=compile_errors,
                        feedback_sent=feedback,
                    )
                )
                final_stage = VerificationStage.COMPILE
                prompt = build_repair_prompt(ctx, previous_code, feedback, profile=self.profile)
                continue

            # 第 3 关：JUnit 5 / Mockito / MockMvc 执行与 JaCoCo 类级覆盖率统计
            test_ok, test_failures, cls_cov, test_raw = self.sandbox.run_test_class(test_fqcn, ctx.fqcn)
            if not test_ok:
                feedback = _format_test_failure_feedback(test_failures, test_raw)
                elapsed_ms = int((time.perf_counter() - t0) * 1000)
                traces.append(
                    AttemptTrace(
                        attempt=attempt,
                        stage_reached=VerificationStage.TEST_EXECUTION,
                        passed=False,
                        duration_ms=elapsed_ms,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        test_failures=test_failures,
                        feedback_sent=feedback,
                    )
                )
                final_stage = VerificationStage.TEST_EXECUTION
                prompt = build_repair_prompt(ctx, previous_code, feedback, profile=self.profile)
                continue

            # 第 4 关：隔离变异测试检查
            mut_res: MutationResult | None = None
            if self.config.enable_mutation_check:
                mut_res = run_mutation_verification(
                    project_dir=self.config.project_dir,
                    ctx=ctx,
                    test_code=candidate_code,
                    max_mutants=self.config.max_mutants_per_class,
                    timeout_seconds=self.config.maven_timeout_seconds,
                )
                if mut_res.total_mutants > 0 and mut_res.killed_mutants == 0:
                    feedback = _format_mutation_feedback(mut_res)
                    elapsed_ms = int((time.perf_counter() - t0) * 1000)
                    traces.append(
                        AttemptTrace(
                            attempt=attempt,
                            stage_reached=VerificationStage.MUTATION_CHECK,
                            passed=False,
                            duration_ms=elapsed_ms,
                            prompt_tokens=llm_resp.prompt_tokens,
                            completion_tokens=llm_resp.completion_tokens,
                            cost_usd=cost,
                            mutation_result=mut_res,
                            feedback_sent=feedback,
                        )
                    )
                    final_stage = VerificationStage.MUTATION_CHECK
                    prompt = build_repair_prompt(ctx, previous_code, feedback, profile=self.profile)
                    continue
                final_mut_score = mut_res.mutation_score if mut_res.total_mutants > 0 else None

            elapsed_ms = int((time.perf_counter() - t0) * 1000)
            traces.append(
                AttemptTrace(
                    attempt=attempt,
                    stage_reached=VerificationStage.PASSED,
                    passed=True,
                    duration_ms=elapsed_ms,
                    prompt_tokens=llm_resp.prompt_tokens,
                    completion_tokens=llm_resp.completion_tokens,
                    cost_usd=cost,
                    mutation_result=mut_res,
                )
            )
            final_cov = cls_cov
            final_stage = VerificationStage.PASSED
            passed_overall = True
            break

        if not passed_overall:
            if backup_test_code is not None:
                ctx.test_path.write_text(backup_test_code, encoding="utf-8")
            elif ctx.test_path.exists():
                ctx.test_path.unlink()

        total_duration_ms = sum(t.duration_ms for t in traces)
        total_prompt = sum(t.prompt_tokens for t in traces)
        total_completion = sum(t.completion_tokens for t in traces)
        total_cost = round(sum(t.cost_usd for t in traces), 6)

        return FileEvalResult(
            fqcn=ctx.fqcn,
            class_name=ctx.class_name,
            test_class_name=f"{ctx.class_name}Test",
            spring_role=ctx.spring_role.value,
            pass_at_1=bool(traces and traces[0].passed),
            pass_within_k=passed_overall,
            attempts_used=len(traces),
            max_retries=self.config.max_retries,
            final_stage=final_stage,
            baseline_coverage=baseline_cls_cov,
            final_coverage=final_cov,
            mutation_score=final_mut_score,
            total_duration_ms=total_duration_ms,
            total_prompt_tokens=total_prompt,
            total_completion_tokens=total_completion,
            total_cost_usd=total_cost,
            generated_test_path=str(ctx.test_path),
            traces=traces,
        )
