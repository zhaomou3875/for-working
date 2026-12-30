"""确定性漏洞修复 Mock 客户端：从 fixtures 读取每轮补丁，支持离线演示完整闭环。"""

from __future__ import annotations

from pathlib import Path

from agent.llm_client import LLMResponse

DEFAULT_MOCK_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "mock"


class MockVulnLLMClient:
    """按 sample_id + attempt 返回预置补丁；负样本返回 NO_ACTION_NEEDED。"""

    def __init__(self, fixtures_dir: Path | None = None) -> None:
        self.fixtures_dir = fixtures_dir or DEFAULT_MOCK_FIXTURES

    def generate(self, system_prompt: str, user_prompt: str, attempt: int, target_class: str) -> LLMResponse:
        sample_dir = self.fixtures_dir / target_class
        candidates = [
            sample_dir / f"attempt-{attempt}.java",
            sample_dir / f"attempt-{attempt}.py",
            sample_dir / f"attempt-{attempt}.txt",
        ]
        for candidate in candidates:
            if candidate.exists():
                code = candidate.read_text(encoding="utf-8").strip()
                if candidate.suffix in {".java", ".py"}:
                    code += "\n"
                return LLMResponse(
                    code=code,
                    prompt_tokens=max(120, len(user_prompt) // 4),
                    completion_tokens=max(40, len(code) // 4),
                )
        raise ValueError(f"No mock fixture for sample `{target_class}` attempt {attempt} under {sample_dir}")
