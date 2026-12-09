"""漏洞修复闭环总控：告警解析 → 误报判别 → 模板检索 → 补丁生成 → 三重验证。"""

from __future__ import annotations

import difflib
import shutil
import time
from pathlib import Path

from agent.config import AgentConfig
from agent.llm_client import LLMClient, OpenAICompatibleClient
from agent.maven_sandbox import MavenSandbox
from agent.models import CompileErrorDetail, TestFailureDetail
from agent.orchestrator import _compute_cost_usd
from agent.vuln.alert_parser import DEFAULT_DATASET_PATH, load_samples
from agent.vuln.mock_client import MockVulnLLMClient
from agent.vuln.models import (
    RepairAction,
    RepairAttemptTrace,
    ScanFinding,
    VulnEvalResult,
    VulnSample,
    VulnStage,
)
from agent.vuln.patch_guard import check_patch
from agent.vuln.poc_generator import PocGenerationResult, PocGenerator
from agent.vuln.prompts import VULN_SYSTEM_PROMPT, build_initial_prompt, build_repair_prompt
from agent.vuln.rule_templates import DEFAULT_TEMPLATES_PATH, load_templates, retrieve_template
from agent.vuln.security_scanner import SecurityScanner
from agent.vuln.semgrep_scanner import SemgrepScanner

DEFAULT_BASELINE_DIR = Path(__file__).resolve().parent / "fixtures" / "baseline"
POC_SUREFIRE_ARGS = ["-Dsurefire.excluded.groups=none"]


def _format_compile_feedback(errors: list[CompileErrorDetail], raw_output: str) -> str:
    if not errors:
        return "Compilation failed (`mvn test-compile`). Raw tail:\n" + "\n".join(raw_output.splitlines()[-20:])
    lines = ["Compilation failed (`mvn test-compile`). Fix these exact javac errors:"]
    for err in errors[:8]:
        location = f"Line {err.line}" + (f", Col {err.column}" if err.column else "")
        lines.append(f"- {location}: {err.message}")
        if err.code_snippet:
            lines.append(f"  Code: `{err.code_snippet}`")
    return "\n".join(lines)


def _format_test_feedback(gate_name: str, failures: list[TestFailureDetail], raw_output: str) -> str:
    if not failures:
        return f"{gate_name} failed. Raw tail:\n" + "\n".join(raw_output.splitlines()[-20:])
    lines = [f"{gate_name} failed. Fix these test failures without weakening the tests:"]
    for failure in failures[:8]:
        lines.append(f"- {failure.test_method} [{failure.failure_type}]: {failure.message}")
    return "\n".join(lines)


def _format_rescan_feedback(findings: list[ScanFinding]) -> str:
    lines = ["SAST rescan still reports the target vulnerability:"]
    for finding in findings[:6]:
        lines.append(f"- L{finding.line} [{finding.rule_id}] {finding.message} | `{finding.evidence}`")
    lines.append("The repair must remove the dangerous sink, not merely rename or wrap it.")
    return "\n".join(lines)


def _count_diff_lines(original: str, patched: str) -> int:
    diff = difflib.unified_diff(original.splitlines(), patched.splitlines(), lineterm="")
    return sum(
        1
        for line in diff
        if (line.startswith("+") or line.startswith("-")) and not line.startswith(("+++", "---"))
    )


class VulnRepairOrchestrator:
    """驱动单个样本的漏洞修复闭环，并在失败时保证源码回滚到漏洞基线。"""

    def __init__(
        self,
        config: AgentConfig,
        dataset_path: Path | None = None,
        templates_path: Path | None = None,
        baseline_dir: Path | None = None,
        restore_after_run: bool = True,
        diff_line_threshold: int = 80,
        use_templates: bool = True,
        llm_client: LLMClient | None = None,
        rescan_engine: str = "builtin",
        semgrep_config: Path | None = None,
        generate_poc: bool = False,
    ) -> None:
        self.config = config
        self.project_dir = config.project_dir
        self.sandbox = MavenSandbox(
            project_dir=config.project_dir,
            timeout_seconds=config.maven_timeout_seconds,
        )
        self.dataset_path = dataset_path or DEFAULT_DATASET_PATH
        self.templates_path = templates_path or DEFAULT_TEMPLATES_PATH
        self.baseline_dir = baseline_dir or DEFAULT_BASELINE_DIR
        self.restore_after_run = restore_after_run
        self.diff_line_threshold = diff_line_threshold
        self.use_templates = use_templates
        self.templates = load_templates(self.templates_path)
        self.scanner = SecurityScanner()
        self.rescan_engine = rescan_engine
        self.semgrep_scanner = (
            SemgrepScanner(project_dir=self.project_dir, config_path=semgrep_config)
            if rescan_engine == "semgrep"
            else None
        )
        if llm_client is not None:
            self.llm = llm_client
        elif config.use_mock:
            self.llm = MockVulnLLMClient()
        else:
            self.llm = OpenAICompatibleClient(config)
        self.generate_poc = generate_poc
        self.poc_generator = (
            PocGenerator(
                project_dir=self.project_dir,
                sandbox=self.sandbox,
                llm_client=self.llm,
                max_attempts=max(1, min(config.max_retries, 3)),
            )
            if generate_poc
            else None
        )

    def run(self, sample_filter: str | None = None) -> list[VulnEvalResult]:
        """按样本清单逐个执行漏洞修复闭环，并在结束后恢复漏洞基线。"""
        samples = load_samples(
            dataset_path=self.dataset_path,
            project_dir=self.project_dir,
            sample_filter=sample_filter,
        )
        if not samples:
            raise ValueError(f"No vulnerability samples matched filter `{sample_filter}` in {self.dataset_path}")
        self._restore_baseline(samples)
        results: list[VulnEvalResult] = []
        try:
            for sample in samples:
                results.append(self._process_sample(sample))
        finally:
            if self.restore_after_run:
                self._restore_baseline(samples)
        return results

    def _restore_baseline(self, samples: list[VulnSample]) -> None:
        """从基线夹具恢复漏洞源码，保证每轮演示可重复。"""
        for sample in samples:
            fixture = self.baseline_dir / sample.source_file
            target = self.project_dir / sample.source_file
            if fixture.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(fixture, target)

    def _read_test_source(self, fqcn: str) -> str:
        """读取验收测试源码，作为 Prompt 中不可修改的契约上下文。"""
        test_path = self.project_dir / "src" / "test" / "java" / Path(*fqcn.split(".")).with_suffix(".java")
        if test_path.exists():
            return test_path.read_text(encoding="utf-8", errors="replace")
        return ""

    def _process_sample(self, sample: VulnSample) -> VulnEvalResult:
        source_path = self.project_dir / sample.source_file
        original_source = source_path.read_text(encoding="utf-8")
        alert = sample.alert
        template = retrieve_template(self.templates, sample.cwe) if self.use_templates else None
        if not alert.root_cause:
            alert.root_cause = (template.root_cause if template else "").strip()
        business_test_code = self._read_test_source(sample.business_test)
        security_test = sample.security_test
        security_test_code = (
            self._read_test_source(sample.security_test)
            if sample.security_test != sample.business_test
            else ""
        )
        poc_generation: PocGenerationResult | None = None
        if self.poc_generator is not None and not sample.is_false_positive:
            poc_generation = self.poc_generator.generate(
                sample,
                alert,
                template,
                original_source,
                business_test_code=business_test_code,
            )
            if poc_generation is not None:
                security_test = poc_generation.test_fqcn
                security_test_code = poc_generation.test_code
        prompt = build_initial_prompt(
            sample,
            alert,
            template,
            original_source,
            business_test_code=business_test_code,
            security_test_code=security_test_code,
        )

        traces: list[RepairAttemptTrace] = []
        passed = False
        action = RepairAction.FAILED.value
        final_stage = VulnStage.LLM_ERROR
        business_passed: bool | None = None
        poc_passed: bool | None = None
        rescan_cleared: bool | None = None
        destructive = False
        final_diff_lines = 0

        for attempt in range(1, self.config.max_retries + 1):
            t0 = time.perf_counter()
            try:
                llm_resp = self.llm.generate(
                    system_prompt=VULN_SYSTEM_PROMPT,
                    user_prompt=prompt,
                    attempt=attempt,
                    target_class=sample.sample_id,
                )
            except Exception as exc:
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.LLM_ERROR,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        feedback_sent=str(exc),
                    )
                )
                final_stage = VulnStage.LLM_ERROR
                break

            candidate_code = llm_resp.code.strip()
            is_no_action = candidate_code.upper().startswith("NO_ACTION_NEEDED")
            cost = _compute_cost_usd(self.config, llm_resp.prompt_tokens, llm_resp.completion_tokens)

            if sample.is_false_positive:
                if is_no_action:
                    traces.append(
                        RepairAttemptTrace(
                            attempt=attempt,
                            stage_reached=VulnStage.NO_ACTION_NEEDED,
                            passed=True,
                            duration_ms=int((time.perf_counter() - t0) * 1000),
                            action=RepairAction.NO_ACTION_NEEDED.value,
                            prompt_tokens=llm_resp.prompt_tokens,
                            completion_tokens=llm_resp.completion_tokens,
                            cost_usd=cost,
                        )
                    )
                    passed = True
                    action = RepairAction.NO_ACTION_NEEDED.value
                    final_stage = VulnStage.NO_ACTION_NEEDED
                    break

                feedback = (
                    "This alert was a false positive: the input is already constrained or the sink is already guarded. "
                    "The expected action is exactly NO_ACTION_NEEDED; do not rewrite safe code."
                )
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.FALSE_POSITIVE_CHECK,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        feedback_sent=feedback,
                        diff_lines=_count_diff_lines(original_source, candidate_code),
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.FALSE_POSITIVE_CHECK
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            if is_no_action:
                feedback = (
                    "This is a confirmed real vulnerability, not a false positive. "
                    "You must return the complete repaired Java source file."
                )
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.FALSE_POSITIVE_CHECK,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.NO_ACTION_NEEDED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        feedback_sent=feedback,
                    )
                )
                final_stage = VulnStage.FALSE_POSITIVE_CHECK
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    "NO_ACTION_NEEDED",
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            diff_lines = _count_diff_lines(original_source, candidate_code)
            guard_issues = check_patch(original_source, candidate_code)
            if guard_issues:
                feedback = "Static patch guard rejected the patch:\n" + "\n".join(f"- {item}" for item in guard_issues)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.PATCH_GUARD,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        guard_issues=guard_issues,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.PATCH_GUARD
                destructive = True
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            source_path.write_text(candidate_code + "\n", encoding="utf-8")

            compiled, compile_errors, compile_raw = self.sandbox.test_compile()
            if not compiled:
                feedback = _format_compile_feedback(compile_errors, compile_raw)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.COMPILE,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        compile_errors=compile_errors,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.COMPILE
                source_path.write_text(original_source, encoding="utf-8")
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            business_ok, business_failures, _, business_raw = self.sandbox.run_test_class(
                sample.business_test, sample.fqcn
            )
            if not business_ok:
                feedback = _format_test_feedback("Business regression test", business_failures, business_raw)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.BUSINESS_REGRESSION,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        business_failures=business_failures,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.BUSINESS_REGRESSION
                destructive = True
                source_path.write_text(original_source, encoding="utf-8")
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            rescan_results = (
                self.semgrep_scanner.scan_file(source_path)
                if self.semgrep_scanner is not None
                else self.scanner.scan_source(candidate_code)
            )
            rescan_findings = [
                finding
                for finding in rescan_results
                if finding.cwe == sample.cwe or finding.rule_id == alert.rule_id
            ]
            if rescan_findings:
                feedback = _format_rescan_feedback(rescan_findings)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.RESCAN,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        rescan_findings=rescan_findings,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.RESCAN
                source_path.write_text(original_source, encoding="utf-8")
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            poc_ok, poc_failures, _, poc_raw = self.sandbox.run_test_class(
                security_test,
                sample.fqcn,
                extra_args=POC_SUREFIRE_ARGS,
            )
            if not poc_ok:
                feedback = _format_test_feedback("Security PoC test", poc_failures, poc_raw)
                traces.append(
                    RepairAttemptTrace(
                        attempt=attempt,
                        stage_reached=VulnStage.POC_VERIFICATION,
                        passed=False,
                        duration_ms=int((time.perf_counter() - t0) * 1000),
                        action=RepairAction.PATCH_APPLIED.value,
                        prompt_tokens=llm_resp.prompt_tokens,
                        completion_tokens=llm_resp.completion_tokens,
                        cost_usd=cost,
                        poc_failures=poc_failures,
                        feedback_sent=feedback,
                        diff_lines=diff_lines,
                        patch_code=candidate_code,
                    )
                )
                final_stage = VulnStage.POC_VERIFICATION
                source_path.write_text(original_source, encoding="utf-8")
                prompt = build_repair_prompt(
                    sample,
                    alert,
                    template,
                    original_source,
                    candidate_code,
                    feedback,
                    attempt,
                    business_test_code=business_test_code,
                    security_test_code=security_test_code,
                )
                continue

            traces.append(
                RepairAttemptTrace(
                    attempt=attempt,
                    stage_reached=VulnStage.PASSED,
                    passed=True,
                    duration_ms=int((time.perf_counter() - t0) * 1000),
                    action=RepairAction.PATCH_APPLIED.value,
                    prompt_tokens=llm_resp.prompt_tokens,
                    completion_tokens=llm_resp.completion_tokens,
                    cost_usd=cost,
                    diff_lines=diff_lines,
                    patch_code=candidate_code,
                )
            )
            passed = True
            action = RepairAction.PATCH_APPLIED.value
            final_stage = VulnStage.PASSED
            business_passed = True
            poc_passed = True
            rescan_cleared = True
            final_diff_lines = diff_lines
            break

        if not passed:
            source_path.write_text(original_source, encoding="utf-8")

        total_duration_ms = sum(trace.duration_ms for trace in traces)
        total_prompt = sum(trace.prompt_tokens for trace in traces)
        total_completion = sum(trace.completion_tokens for trace in traces)
        total_cost = round(sum(trace.cost_usd for trace in traces), 6)
        adoption = passed and not destructive and (
            sample.is_false_positive or final_diff_lines <= self.diff_line_threshold
        )

        return VulnEvalResult(
            sample_id=sample.sample_id,
            title=sample.title,
            cwe=sample.cwe,
            severity=sample.severity,
            is_false_positive=sample.is_false_positive,
            expected_action=sample.expected_action,
            actual_action=action,
            pass_at_1=bool(traces and traces[0].passed),
            pass_within_k=passed,
            attempts_used=len(traces),
            max_retries=self.config.max_retries,
            final_stage=final_stage,
            business_test_passed=business_passed,
            poc_test_passed=poc_passed,
            rescan_cleared=rescan_cleared,
            destructive_patch=destructive,
            diff_lines=final_diff_lines,
            adoption=adoption,
            total_duration_ms=total_duration_ms,
            prompt_tokens=total_prompt,
            completion_tokens=total_completion,
            cost_usd=total_cost,
            root_cause=alert.root_cause,
            poc_generated=poc_generation is not None,
            poc_generation_attempts=poc_generation.attempts if poc_generation is not None else 0,
            poc_valid_on_vulnerable=bool(poc_generation and poc_generation.valid_on_vulnerable),
            generated_poc_fqcn=poc_generation.test_fqcn if poc_generation is not None else "",
            traces=traces,
        )
