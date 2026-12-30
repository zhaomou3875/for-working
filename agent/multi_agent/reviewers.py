"""多 Agent 并行审查：三个独立视角的结构化发现生成、JSON 解析与 Mock 夹具。"""

from __future__ import annotations

import json
from abc import ABC, abstractmethod
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from agent.llm_client import LLMClient
from agent.multi_agent.models import (
    ReviewAgentOutput,
    ReviewPanelOutput,
    ReviewRequest,
    ReviewerSpec,
)
from agent.multi_agent.prompts import build_review_prompt
from agent.vuln.models import VulnSample
from agent.vuln.state import FindingStatus, ReviewFinding

DEFAULT_REVIEW_FIXTURES_DIR = Path(__file__).resolve().parents[1] / "vuln" / "fixtures" / "reviews"

_COMMON_REVIEW_RULES = """
You are an independent code reviewer in a multi-agent security repair pipeline.
The candidate patch you receive already passed deterministic compile, business regression, SAST rescan and existing security PoC gates.
You cannot modify files or run commands; you only inspect the supplied text and return structured findings.
Return ONLY the JSON object requested by the user; never wrap it in markdown fences or add prose.
Only report concrete, verifiable problems. Reporting no findings ({"findings": []}) is a valid and preferred outcome when no real issue exists.
Never report style, naming, refactoring preferences, or speculative concerns.
"""

_REVIEWER_SPECS: tuple[ReviewerSpec, ...] = (
    ReviewerSpec(
        name="security_semantic",
        title="Security Semantics Reviewer",
        focus=(
            "Focus: Does the candidate actually eliminate the root cause of the reported CWE, or does it only silence "
            "the scanner? Look for alternate payloads, missing canonicalization/validation, weak allowlists, incomplete "
            "sanitization, swapped security context, and security control regressions. If you can prove a remaining "
            "bypass, provide an executable security_test for the project's test framework that fails on the candidate "
            "and passes on a correct repair."
        ),
        system_prompt=(
            _COMMON_REVIEW_RULES
            + "\nRole: Security Semantics Reviewer. Judge root-cause elimination and concrete bypasses for the reported CWE."
        ),
    ),
    ReviewerSpec(
        name="regression_compatibility",
        title="Regression & Compatibility Reviewer",
        focus=(
            "Focus: Does the candidate preserve public API signatures, exception semantics, return values and behavior "
            "for legitimate inputs? Look for edge cases not covered by the existing business test. If you find a "
            "concrete regression, provide an executable regression_test for the project's test framework that fails on "
            "the candidate and passes on a correct repair."
        ),
        system_prompt=(
            _COMMON_REVIEW_RULES
            + "\nRole: Regression & Compatibility Reviewer. Judge behavioral contracts, signatures, and edge-case regressions."
        ),
    ),
    ReviewerSpec(
        name="adversarial_poc",
        title="Adversarial PoC Reviewer",
        focus=(
            "Focus: Act as an attacker against the candidate patch. Construct a concrete malicious input or sequence that "
            "still bypasses the fix. Prefer an executable security_test for the project's test framework that fails on "
            "the candidate and passes on a correct repair. If you cannot construct a bypass, return {\"findings\": []}."
        ),
        system_prompt=(
            _COMMON_REVIEW_RULES
            + "\nRole: Adversarial PoC Reviewer. Try to break the candidate with a concrete, executable attack."
        ),
    ),
)

REVIEWER_SPECS = _REVIEWER_SPECS

_ALLOWED_KINDS = {"security_test", "regression_test", "sast_rule", "none"}


def parse_review_findings(raw_text: str, spec: ReviewerSpec, sample: VulnSample) -> tuple[list[ReviewFinding], bool]:
    """把审查 Agent 的文本响应解析为结构化发现；返回 (findings, parse_ok)。"""
    text = (raw_text or "").strip()
    if not text:
        return [], False
    if text.upper().startswith("NO_FINDING") or text.upper().startswith("NO_FINDINGS"):
        return [], True

    first = text.find("{")
    last = text.rfind("}")
    if first == -1 or last == -1 or last < first:
        return [], False
    try:
        payload = json.loads(text[first : last + 1], strict=False)
    except (json.JSONDecodeError, TypeError):
        return [], False
    if not isinstance(payload, dict) or not isinstance(payload.get("findings"), list):
        return [], False

    findings: list[ReviewFinding] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(payload["findings"], start=1):
        if not isinstance(item, dict):
            continue
        summary = str(item.get("summary", "")).strip()
        if not summary:
            continue
        verification = item.get("verification")
        if not isinstance(verification, dict):
            verification = {}
        kind = str(verification.get("kind", "none")).strip().lower()
        if kind not in _ALLOWED_KINDS:
            kind = "none"
        finding_id = str(item.get("finding_id") or f"{spec.name}-{index}").strip()
        if finding_id in seen_ids:
            finding_id = f"{spec.name}-{index}"
        seen_ids.add(finding_id)
        try:
            line_no = int(item.get("line", 0))
        except (TypeError, ValueError):
            line_no = 0
        severity = str(item.get("severity", "medium")).strip().lower()
        if severity not in {"high", "medium", "low"}:
            severity = "medium"
        findings.append(
            ReviewFinding(
                finding_id=finding_id,
                source_agent=spec.name,
                file_path=str(item.get("file_path") or sample.source_file),
                line=line_no,
                summary=summary,
                severity=severity,
                evidence=str(item.get("evidence", "")),
                reproduction=str(item.get("reproduction", "")),
                suggested_fix=str(item.get("suggested_fix", "")),
                status=FindingStatus.ADVISORY,
                verification_kind=kind,
                verification_test_fqcn=str(verification.get("test_fqcn", "") or ""),
                verification_test_code=str(verification.get("test_code", "") or ""),
                verification_cwe=str(verification.get("cwe", "") or ""),
                verification_rule_id=str(verification.get("rule_id", "") or ""),
            )
        )
    return findings, True


class ReviewAgent(ABC):
    """单个审查 Agent 的统一接口。"""

    def __init__(self, spec: ReviewerSpec) -> None:
        self.spec = spec
        self.name = spec.name

    @abstractmethod
    def review(self, request: ReviewRequest) -> ReviewAgentOutput:
        ...


class LLMReviewAgent(ReviewAgent):
    """通过 LLM 生成结构化审查发现的审查 Agent。"""

    def __init__(self, spec: ReviewerSpec, llm_client: LLMClient) -> None:
        super().__init__(spec)
        self.llm = llm_client

    def review(self, request: ReviewRequest) -> ReviewAgentOutput:
        prompt = build_review_prompt(request, self.spec)
        try:
            response = self.llm.generate(
                system_prompt=self.spec.system_prompt,
                user_prompt=prompt,
                attempt=1,
                target_class=f"{request.sample.sample_id}:{self.spec.name}",
            )
        except Exception as exc:
            return ReviewAgentOutput(agent=self.name, parse_ok=False, error=f"{type(exc).__name__}: {exc}")

        findings, parse_ok = parse_review_findings(
            response.raw_text or response.code, self.spec, request.sample
        )
        return ReviewAgentOutput(
            agent=self.name,
            findings=findings,
            prompt_tokens=response.prompt_tokens,
            completion_tokens=response.completion_tokens,
            parse_ok=parse_ok,
            error="" if parse_ok else "Invalid review JSON response",
        )


class FixtureReviewAgent(ReviewAgent):
    """离线 Mock 审查 Agent：读取 fixtures/<sample_id>/<agent>.json。"""

    def __init__(self, spec: ReviewerSpec, fixtures_dir: Path) -> None:
        super().__init__(spec)
        self.fixtures_dir = fixtures_dir

    def review(self, request: ReviewRequest) -> ReviewAgentOutput:
        fixture = self.fixtures_dir / request.sample.sample_id / f"{self.spec.name}.json"
        if not fixture.exists():
            return ReviewAgentOutput(agent=self.name, findings=[], parse_ok=True)
        text = fixture.read_text(encoding="utf-8")
        findings, parse_ok = parse_review_findings(text, self.spec, request.sample)
        return ReviewAgentOutput(
            agent=self.name,
            findings=findings,
            parse_ok=parse_ok,
            error="" if parse_ok else f"Invalid fixture JSON: {fixture}",
        )


class ReviewPanel:
    """并行扇出多个审查 Agent；每个 Agent 只看到同一个只读候选补丁，彼此发现不可见。"""

    def __init__(self, agents: list[ReviewAgent], max_workers: int | None = None) -> None:
        self.agents = list(agents)
        if not self.agents:
            self.max_workers = 1
        else:
            self.max_workers = max(1, min(max_workers or len(self.agents), len(self.agents)))

    def review(self, request: ReviewRequest) -> ReviewPanelOutput:
        if not self.agents:
            return ReviewPanelOutput()

        def run(agent: ReviewAgent) -> ReviewAgentOutput:
            try:
                return agent.review(request)
            except Exception as exc:
                return ReviewAgentOutput(agent=agent.name, parse_ok=False, error=f"{type(exc).__name__}: {exc}")

        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = [executor.submit(run, agent) for agent in self.agents]
            return ReviewPanelOutput(outputs=[future.result() for future in futures])


def build_llm_review_panel(
    llm_client: LLMClient,
    specs: tuple[ReviewerSpec, ...] | list[ReviewerSpec] | None = None,
    max_workers: int | None = None,
) -> ReviewPanel:
    selected = list(specs or REVIEWER_SPECS)
    return ReviewPanel([LLMReviewAgent(spec, llm_client) for spec in selected], max_workers=max_workers)


def build_fixture_review_panel(
    fixtures_dir: Path | None = None,
    specs: tuple[ReviewerSpec, ...] | list[ReviewerSpec] | None = None,
    max_workers: int | None = None,
) -> ReviewPanel:
    directory = fixtures_dir or DEFAULT_REVIEW_FIXTURES_DIR
    selected = list(specs or REVIEWER_SPECS)
    return ReviewPanel([FixtureReviewAgent(spec, directory) for spec in selected], max_workers=max_workers)
