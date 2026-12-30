"""运行时配置模块：负责从环境变量和命令行参数组装 AgentConfig。"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


@dataclass
class AgentConfig:
    """验证 Agent 的运行时配置（Java Maven 与 Python pytest 共用）。"""

    project_dir: Path
    output_dir: Path = Path("reports")
    # 闭环自我修复的最大尝试次数（例如 3 次用于统计 Pass@3）
    max_retries: int = 3
    # 单次 Maven 子进程超时上限，防止生成了死循环测试把进程卡死
    maven_timeout_seconds: int = 120
    # 是否启用第 4 关：轻量级变异测试（用来识别“能编译通过但抓不住 Bug”的弱测试）
    enable_mutation_check: bool = True
    max_mutants_per_class: int = 6
    # True 时启用内置 MockLLMClient，不消耗真实 API 额度即可演示完整纠错链路
    use_mock: bool = False
    model: str = "gpt-4o-mini"
    api_base: str = "https://api.openai.com/v1"
    api_key: str = ""
    # 代码生成场景建议较低温度，降低随机性与方法签名幻觉
    temperature: float = 0.2
    # 默认参考单价（美元 / 百万 Token），用于在报告中估算成本
    input_price_per_1m_usd: float = 0.15
    output_price_per_1m_usd: float = 0.60
    # 单测生成模式默认跳过独立维护的安全靶场包，避免两套流水线互相覆盖测试
    exclude_package_prefixes: tuple[str, ...] = ("com.example.security",)

    @classmethod
    def from_env(cls, project_dir: Path, **overrides: object) -> "AgentConfig":
        """优先读取环境变量，再应用 CLI 传入的显式覆盖参数。"""
        api_key = os.getenv("OPENAI_API_KEY", "").strip()
        api_base = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
        model = os.getenv("LLM_MODEL", "gpt-4o-mini").strip()
        cfg = cls(
            project_dir=project_dir,
            api_key=api_key,
            api_base=api_base,
            model=model,
        )
        for key, value in overrides.items():
            if value is not None and hasattr(cfg, key):
                setattr(cfg, key, value)
        return cfg
