# Java & Spring Boot Verify Agent — 单测生成与漏洞修复的确定性验证闭环系统

[![security-repair](https://github.com/zhaomou3875/for-working/actions/workflows/security-repair.yml/badge.svg)](https://github.com/zhaomou3875/for-working/actions/workflows/security-repair.yml)

本项目实现了一个 **Python 调度 + Java/Maven 与 Python/pytest 确定性沙箱验证** 的闭环系统，包含两条流水线：面向 AI 生成单测的质量验证（`test` 模式），以及面向 SAST 漏洞的自动修复与复扫验证（`vuln` 模式）。

## 项目成果

- **20 样本漏洞修复基准**：14 个真漏洞 Pass@1 `14/14`，6 个误报识别 `6/6`，破坏性修复率 `0%`，复扫消警率 `100%`，采纳率 `20/20`
- **真实 Semgrep 全量复扫**：20 样本正式评测切换到 `--rescan-engine semgrep` 后仍保持 Pass@1 `14/14`、误报 `6/6`、复扫消警率 `100%`
- **消融实验**：关闭 CWE 模板检索后 Pass@K 从 `100%` 降至 `20%`，验证模板检索对修复质量的贡献
- **工程化能力**：SARIF 多源接入、真实 Semgrep 复扫、自动 PoC 生成、人工采纳回填、GitHub Actions CI
- **多 Agent 协同审查（M2）**：3 个审查 Agent 并行审查候选补丁，确定性 Verifier 只认可执行复现测试或 SAST 规则证实的问题（`verified`），再统一修复；困难样本中单 Agent 四重门禁 2/2 但隐藏 PoC 0/2，多 Agent 隐藏 PoC 2/2
- **Python / pytest 多语言适配（M3）**：同一套闭环接入 `PythonPytestAdapter`，Java 与 Python 困难样本结果一致（单 Agent 隐藏 PoC 0/2 → 多 Agent 2/2）；真实 `qwen3-vl:4b` 在 4 个 Python 样本上单/多 Agent 均 Pass@K 3/3、误报 1/1

![评测看板](docs/assets/dashboard.png)

[项目详细说明](docs/project-overview.md) · [官方评测报告](docs/reports/official_20samples.md) · [评测看板](docs/reports/official_20samples_dashboard.html) · [Semgrep 20 样本报告](docs/reports/official_20samples_semgrep.md) · [Semgrep 看板](docs/reports/official_20samples_semgrep_dashboard.html) · [消融实验](docs/reports/ablation_no_templates.md) · [Semgrep 7 样本记录](docs/reports/semgrep_rescan_demo.md) · [CI 报告](docs/ci/ci_report.md)

## 漏洞修复与复扫验证（`vuln` 模式）

面向安全研发场景的完整修复 Agent：**告警解析 → 误报判别 → CWE 分级模板检索 → 补丁生成 → 编译 + 业务回归 + SAST 复扫 + PoC 攻击验证**。

```mermaid
flowchart LR
    A[SAST Alert / SARIF] --> B[告警解析与上下文定位]
    B --> C{误报判别}
    C -->|误报| D[NO_ACTION_NEEDED]
    C -->|真实漏洞| E[CWE 分级模板检索]
    E --> F[LLM 生成完整修复补丁]
    F --> G[补丁护栏]
    G --> H[四重确定性门禁]
    H --> H1[编译]
    H --> H2[业务回归]
    H --> H3[SAST 复扫]
    H --> H4[PoC 攻击验证]
    H --> I{全部通过?}
    I -->|否| J[结构化失败反馈] --> F
    I -->|是| K[评测报告 + 单页数据看板]
```

- **正负样本对照库**：`agent/vuln/data/owasp_java_samples.json` 内置 7 个样本（5 个真漏洞 + 2 个误报）；`owasp_java_benchmark_v2.json` 扩展为 20 个样本（14 个真漏洞 + 6 个误报），覆盖 CWE-89/22/918/94/798/79/78/502/611/284/327/601/209/117 共 14 类 CWE。
- **双重防假修复门禁**：修复不仅要求“SAST 不报警”，还必须让原有 JUnit 业务测试全绿、PoC 攻击测试从“可攻破”变为“被拦截”。
- **验收契约注入**：业务回归与 PoC 攻击测试源码会作为“不可修改的验收契约”进入修复 Prompt，避免模型修复方向偏离真实测试语义。
- **CWE 分级模板库**：`templates/cwe_rules.json` 按 CWE + 风险等级提供推荐安全 API、反模式约束与验证要求。
- **多源告警接入**：`agent/vuln/sarif_parser.py` 支持 SARIF 2.1.0，可归一化 Semgrep / CodeQL / Sonar 等扫描器的告警。
- **真实 Semgrep 复扫**：`--rescan-engine semgrep` 调用真实 Semgrep CLI，内置 `templates/semgrep_rules.yml` 覆盖 14 类 CWE；默认的 `builtin` 规则作为离线 fallback。
- **自动 PoC 生成**：`--generate-poc` 让 LLM 根据漏洞上下文生成 JUnit 5 攻击测试，并先在漏洞基线上验证“测试确实会失败”，通过后才作为修复验收契约。
- **根因与人工采纳**：样本/告警带结构化 `root_cause` 字段；`--review-file` 可回填真实人工采纳记录，报告中区分门禁采纳与人工采纳。
- **评测与数据看板**：输出 Pass@1/Pass@K、误报识别率、破坏性修复率、复扫消警率与采纳率，并生成零依赖单页 `dashboard.html`。

```powershell
# 离线 Mock 演示（无需 API Key）
python -m agent.cli --mode vuln --mock

# 单样本演示
python -m agent.cli --mode vuln --mock --sample SQLI-01

# 接入真实 OpenAI 兼容模型
$env:OPENAI_API_KEY="your-api-key"
$env:OPENAI_BASE_URL="https://api.deepseek.com/v1"
$env:LLM_MODEL="deepseek-chat"
python -m agent.cli --mode vuln --max-retries 3

# 消融实验：模板引导 vs 裸 Prompt，分别产出独立报告与看板
python -m agent.cli --mode vuln --max-retries 3 --run-label template
python -m agent.cli --mode vuln --max-retries 3 --no-templates --run-label baseline

# 20 样本扩展基准（14 个真漏洞 + 6 个误报，需真实模型）
$env:OPENAI_API_KEY="ollama"
$env:OPENAI_BASE_URL="http://127.0.0.1:11434/v1"
$env:LLM_MODEL="qwen3-vl:4b"
python -m agent.cli --mode vuln --dataset agent/vuln/data/owasp_java_benchmark_v2.json --max-retries 3 --run-label ollama_qwen3vl4b_20samples_official

# 归一化 SARIF 2.1.0 报告（Semgrep / CodeQL / Sonar 等）
python -m agent.cli --mode vuln --sast-report reports/semgrep.sarif --project target-java-app

# 使用真实 Semgrep 作为复扫引擎（需先安装 semgrep：python -m pip install semgrep）
python -m agent.cli --mode vuln --rescan-engine semgrep --mock --sample SQLI-01 --run-label semgrep_demo

# 自动生成并验证 PoC（使用真实模型；测试必须在漏洞基线上先失败）
$env:OPENAI_API_KEY="ollama"
$env:OPENAI_BASE_URL="http://127.0.0.1:11434/v1"
$env:LLM_MODEL="qwen3-vl:4b"
python -m agent.cli --mode vuln --sample SQLI-01 --generate-poc --max-retries 3 --run-label poc_generated

# 回填人工 Review 采纳记录
python -m agent.cli --mode vuln --dataset agent/vuln/data/owasp_java_benchmark_v2.json --review-file reviews.json --run-label reviewed
```

`reviews.json` 格式：

```json
{
  "reviews": {
    "SQLI-01": {"adopted": true, "reviewer": "security-team", "note": "merged in PR"},
    "FP-SQL-01": {"adopted": true, "reviewer": "security-team"}
  }
}
```

评测产物：`reports/vuln_eval_report*.json`、`reports/vuln_eval_report*.md`、`reports/dashboard*.html`（`--run-label` 会追加批次后缀）；SARIF 归一化结果写入 `reports/sarif_alerts.json`。

### 4. GitHub Action / CI 集成

仓库根目录的 `action.yml` 可直接作为 composite action 使用，`.github/workflows/security-repair.yml` 提供一个 PR 触发的离线演示。真实模型运行需在 GitHub Secrets 配置 `OPENAI_API_KEY`、`OPENAI_BASE_URL` 和 `LLM_MODEL`：

```yaml
- uses: ./
  with:
    mode: vuln
    dataset: agent/vuln/data/owasp_java_benchmark_v2.json
    max-retries: "3"
    run-label: ci
```

离线 CI 演示使用 `mock: "true"`，不需要模型密钥。

### 评测记录（2026-12-09）

| 配置 | Pass@1 | Pass@K | 误报识别率 | 破坏性修复率 | 采纳率 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Mock（确定性夹具，7 样本） | 20% | 100% | 100% | 0% | 100% |
| Mock（7 样本，真实 Semgrep 复扫） | 20% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板检索（7 样本首轮） | 80% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板检索（20 样本扩展） | 100% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板 + 真实 Semgrep 复扫（20 样本扩展） | 100% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` 裸 Prompt（7 样本消融） | 20% | 20% | 100% | 0% | 42.86% |

20 样本扩展集正式测评使用本机 Ollama 的 `qwen3-vl:4b`：14 个真漏洞全部 Pass@1，6 个误报全部识别为 `NO_ACTION_NEEDED`，复扫消警率 100%，采纳率 20/20；共 29,233 tokens、平均 11.31s/样本。同一批 20 样本再切换到真实 Semgrep 复扫引擎复跑，仍保持 Pass@1 14/14、误报 6/6、复扫消警率 100%（26,087 tokens、平均 19.73s/样本）。此前的 7 样本官方测评 Pass@1 为 80%，说明样本扩展后模板引导仍能覆盖新增的 CWE-79/78/502/611/284/327/601/209/117。消融实验显示，关闭 CWE 模板后 Pass@K 从 100% 降至 20%，模板检索对修复闭环贡献显著。报告中的美元成本为按默认单价估算，本地 Ollama 推理无实际 API 费用。官方报告：[docs/reports/official_20samples.md](docs/reports/official_20samples.md)；看板：[docs/reports/official_20samples_dashboard.html](docs/reports/official_20samples_dashboard.html)；Semgrep 正式报告：[docs/reports/official_20samples_semgrep.md](docs/reports/official_20samples_semgrep.md)。

## 多 Agent 协同审查与统一修复（M2 扩展）

单 Agent 的四重门禁只能证明补丁“通过已有测试与复扫”，无法发现测试集之外的绕过路径：一个看似合理的补丁可以同时通过编译、业务回归、SAST 复扫与全部现有 PoC，但隐藏攻击仍然成功。M2 在四重门禁之后增加 **并行多 Agent 审查 + 确定性 Verifier + 统一修复**，核心边界是：**审查 Agent 可以提出任何意见，但只有能被可执行测试或 SAST 规则复现的问题（`verified`）才允许触发代码修改**。

```mermaid
flowchart LR
    F[LLM 生成/修复补丁] --> G[补丁护栏]
    G --> H[四重确定性门禁]
    H -->|失败| J[结构化反馈] --> F
    H -->|全部通过| R[并行审查面板 ×3]
    R --> V{确定性 Verifier}
    V -->|复现测试在候选补丁上失败 / SAST 规则复现| FIX[verified: 统一修复 Prompt]
    V -->|测试通过 / 编译失败 / 无法复现| REJ[rejected: 不阻塞]
    V -->|无任何可执行证据| ADV[advisory: 仅记录]
    FIX --> F
    V -->|无 verified| ACC[接受补丁 → 报告/看板]
```

- **三个独立审查 Agent**（`agent/multi_agent/reviewers.py`）：`security_semantic`（根因是否真正消除、是否存在替代 payload）、`regression_compatibility`（签名/行为契约/边界回归）、`adversarial_poc`（以攻击者视角构造仍可利用的输入）。三者并行扇出、只读同一份候选补丁、彼此看不到对方发现，结构化 JSON 输出，允许返回 `{"findings": []}`。
- **确定性 Verifier**（`agent/multi_agent/verifier.py`）：不调用 LLM 做裁判。审查 Agent 给出的 JUnit 5 复现测试会被写入临时测试路径，**在当前候选补丁上执行**：测试失败 → 问题真实，`verified`；测试通过 → 问题不复现，`rejected`；测试编译失败/未执行/无测试代码 → `rejected`/`advisory`。无论结果如何都会清理临时测试文件，且拒绝覆盖已有测试文件。
- **统一修复**：只有本轮 `verified` 问题会合并进入一次统一修复 Prompt（`build_review_fix_prompt`），下一轮重新执行补丁护栏、四重门禁与审查面板；`advisory`/`rejected` 不阻塞接受补丁。预算（`max_retries`）耗尽仍有 `verified` 问题时标记 `review_verification` 与 `needs_human=True`，回滚到漏洞基线。
- **共享状态与指标**：`RepairState` 统一记录 `round`、`candidate_diff`、`gate_results`、`verified_issues`、`advisory_notes`、`rejected_findings`、`budget_left`；报告与看板新增审查轮次、三态发现数与每个审查 Agent 的精确率（`verified / proposed`）。
- **语言扩展接口**：M1 抽取的 `LanguageAdapter`（`detect` / `compile_or_syntax_check` / `run_tests` / `run_sast` / `run_poc` / `sandbox`）让 Verifier 与审查面板不绑定具体语言；M3 已接入 `PythonPytestAdapter`（见下节）。

### 困难样本对比：单 Agent 四门禁 vs 多 Agent 协同

`agent/vuln/m2_benchmark.py` 构造了两个“看起来合理但不完整”的候选补丁，它们都能通过编译、业务回归、内置/Semgrep 复扫与现有 PoC，但分别被隐藏的绝对路径绕过测试和 IPv6 回环绕过测试攻破：

| 模式 | 四重门禁通过 | 隐藏 PoC 通过 | 有效修复（门禁 + 隐藏 PoC） | 平均尝试 | 审查轮次 | 审查发现 V/A/R | Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent | 2/2 | 0/2 | 0/2 | 1.0 | 0 | 0/0/0 | 2,498 |
| 多 Agent | 2/2 | 2/2 | 2/2 | 2.0 | 4 | 2/0/2 | 5,957 |

- `PATH-01`：候选补丁仅拦截包含 `..` 的文件名并调用 `normalize()`（能骗过现有测试与内置/Semgrep 规则），但仍允许读取 `baseDir` 之外的绝对路径；`security_semantic` 给出复现测试，Verifier 在候选上运行失败 → `verified` → 统一修复补上 `startsWith` 包含性校验。
- `SSRF-01`：候选补丁只用 IPv4 字面量黑名单，`[::1]` 绕过；`adversarial_poc` 给出 IPv6 回环复现测试 → `verified` → 统一修复改为 `InetAddress` + `isLoopbackAddress/isSiteLocalAddress/...`。
- 第二轮审查中，修复后的安全补丁让同一复现测试通过，Verifier 将其判为 `rejected`（不再触发修改），体现“同一发现随候选补丁变化而重新裁决”。
- 使用 `builtin` 与真实 `semgrep` 复扫引擎分别运行，四门禁/隐藏 PoC 结果一致；7 样本标准 Mock 基准的单 Agent 指标与此前完全一致（Pass@1 1/5、Pass@K 5/5、误报 2/2、14,482 tokens、$0.002951）。

```powershell
# 困难样本：单 Agent vs 多 Agent（内置规则 / 真实 Semgrep）
python -m agent.vuln.m2_benchmark --rescan-engine builtin --label mock
python -m agent.vuln.m2_benchmark --rescan-engine semgrep --label mock_semgrep

# 标准 7 样本基准的多 Agent Mock 演示
python -m agent.cli --mode vuln --mock --multi-agent --run-label multi_mock

# 真实模型 + 多 Agent 审查
python -m agent.cli --mode vuln --multi-agent --dataset agent/vuln/data/owasp_java_benchmark_v2.json --rescan-engine semgrep --run-label ollama_multi
```

### 真实模型 20 样本运行记录（2026-12-30）

使用本机 Ollama `qwen3-vl:4b` 与内置复扫引擎，对 20 样本扩展基准分别运行同日单 Agent 基线与多 Agent 分支：

| 配置 | Pass@1 | Pass@K | 误报识别 | 审查轮次 | 审查发现 V/A/R | Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent 基线（同日） | 13/14 | 13/14 | 6/6 | 0 | 0/0/0 | 29,697 |
| 多 Agent 审查 | 12/14 | 13/14 | 6/6 | 13 | 0/0/0 | 94,372 |

- 两次运行都在 `SECRET-01` 上连续 3 次生成编译不通过而失败（多 Agent 分支该样本未进入审查），说明这是 4B 模型生成稳定性的波动，与审查步骤无关；多 Agent 分支的 `SPEL-01` 首轮生成编译失败、第二轮通过，使 Pass@1 比单 Agent 少 1 个样本，Pass@K 仍一致（13/14）。
- 13 个通过四重门禁的正样本共触发 13 轮审查（3 个审查 Agent × 13 = 39 次调用），4B 审查 Agent 全部返回 `{"findings": []}`，没有误触发统一修复，也没有把正确补丁改坏；代价是总 Token 从 29,697 增至 94,372（约 3.2 倍）。
- 真实 4B 审查模型偏保守，因此“多 Agent 抓住四门禁漏掉的漏洞”的直接证据来自上面的困难样本对比（确定性 Mock 候选与审查发现 + 真实 Maven 执行 Verifier）；真实模型审查的召回率仍需更强模型验证。真实模型报告：[多 Agent](docs/reports/m2_ollama_20samples_multi.md) · [多 Agent 看板](docs/reports/m2_ollama_20samples_multi_dashboard.html) · [同日单 Agent 基线](docs/reports/m2_ollama_20samples_single_baseline.md)。

对比报告：[内置规则对比](docs/reports/m2_single_vs_multi_mock.md) · [真实 Semgrep 对比](docs/reports/m2_single_vs_multi_mock_semgrep.md) · [多 Agent 困难样本看板](docs/reports/m2_hard_multi_dashboard.html)。多 Agent 评测报告与看板沿用 `reports/vuln_eval_report*.json`、`reports/dashboard*.html`，并额外包含 `review_rounds`、`review_findings`、`review_agent_errors`、`repair_state` 等字段。

## 多语言扩展：Python / pytest 适配（M3）

M3 把 M1 抽出的 `LanguageAdapter`、M2 的并行审查、确定性 Verifier 与统一修复 Prompt 接到第二个语言：**Python + pytest**。同一条 `vuln` 流水线现在可通过 `create_adapter` 根据 `pom.xml` / `pyproject.toml` 自动选择 `JavaMavenAdapter` 或 `PythonPytestAdapter`，不需要复制修复编排逻辑。

- **确定性 Python 沙箱**：`agent/adapters/python_sandbox.py` 用 `ast.parse` 检查全项目语法，用 `pytest --junitxml` 执行测试并解析失败详情；collection/import 错误被标记为 `CollectionError`，Verifier 不会把它误判为“复现成功”。
- **Python SAST 与模板**：内置 `agent/vuln/python_security_scanner.py`（CWE-89/78/22）、真实 Semgrep 配置 `templates/semgrep_python_rules.yml` 与 Python 专用修复模板 `templates/cwe_rules_python.json`；`templates/cwe_rules.json` 继续服务 Java。
- **语言无关 Prompt 与 Verifier**：`LanguageProfile` 统一驱动首轮修复、失败重试、三审查 Agent 和统一修复 Prompt（Java 用 JUnit 5，Python 用 pytest 的测试引用、代码围栏与安全 API 约束）；Verifier 通过适配器归一化测试引用（`tests.test_xxx` / `tests/test_xxx.py`）并保留路径穿越防护。
- **语言无关补丁护栏**：Python 适配器使用 `check_python_patch` 检查公开函数/类是否被删除或改名、文件是否异常缩水、补丁是否为空或未修改；Java 继续使用原有 `check_patch`。
- **Python 靶场与基准**：`target-python-app/` 提供 3 个漏洞模块、1 个误报模块与 2 个困难样本模块；`agent/vuln/data/owasp_python_samples.json` 为标准 4 样本集，`m3_hard_cases.json` 为困难样本集。`agent/vuln/m2_benchmark.py` 已泛化为按项目自动选择适配器，保留 M2 命令兼容性的同时输出 M3 Python 对比报告。

### Python 标准 4 样本（Mock，2026-12-30）

| 配置 | Pass@1 | Pass@K | 误报识别 | 破坏性修复率 | 复扫消警率 | 采纳率 | 平均尝试 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent（4 样本） | 1/3 (33.33%) | 3/3 (100%) | 1/1 (100%) | 0% | 100% | 100% | 1.67 |
| 多 Agent（4 样本） | 1/3 (33.33%) | 3/3 (100%) | 1/1 (100%) | 0% | 100% | 100% | 1.67 |

多 Agent Mock 在 3 个正样本上触发 3 轮审查，`regression_compatibility` 返回 1 条缺少可执行复现的 advisory 建议，被保留记录且不阻塞接受；审查夹具是离线确定性数据，不产生真实评审 Token。

### Python 困难样本：单 Agent 四门禁 vs 多 Agent 协同

| 模式 | 四重门禁通过 | 隐藏 PoC 通过 | 有效修复（门禁 + 隐藏 PoC） | 平均尝试 | 审查轮次 | 审查发现 V/A/R | Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent | 2/2 | 0/2 | 0/2 | 1.0 | 0 | 0/0/0 | 1,896 |
| 多 Agent | 2/2 | 2/2 | 2/2 | 2.0 | 4 | 2/0/2 | 4,473 |

- `PY-HARD-PATH-01`：候选补丁只拦截文件名中的 `..` 并调用了 `resolve()`，能通过现有业务测试、`../secret.txt` PoC 与内置/Semgrep 复扫，但绝对路径仍可读取基础目录外的文件；`security_semantic` 给出 pytest 复现测试，Verifier 在候选补丁上运行失败 → `verified` → 统一修复改用 `relative_to(base)` 包含性校验。
- `PY-HARD-SQL-01`：候选补丁参数化了 `status`，但对 `sort_column` 只做分号黑名单并拼接查询，能通过现有分号 PoC 与复扫，但 `(CASE WHEN ...)` 等任意 SQL 表达式仍可进入 `ORDER BY`；`adversarial_poc` 给出 pytest 复现测试 → `verified` → 统一修复改用显式列名映射白名单。
- 第二轮审查中，修复后的候选让同一复现测试通过，Verifier 判为 `rejected` 并清理临时测试文件；`builtin` 与真实 `semgrep` 复扫引擎下结果一致。
- 回归检查：M3 改动后 Java 7 样本标准 Mock（Pass@1 1/5、Pass@K 5/5、误报 2/2）与 Java 困难样本对比（2/2 四门禁、隐藏 PoC 0/2 → 2/2）指标保持不变。

### 真实模型 Python 4 样本记录（2026-12-30）

使用本机 Ollama `qwen3-vl:4b` + 内置复扫引擎在同一套 Python 样本上运行：

| 配置 | Pass@1 | Pass@K | 误报识别 | 审查轮次 | 审查发现 V/A/R | Tokens | 成本估算 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent 基线 | 2/3 (66.67%) | 3/3 | 1/1 | 0 | 0/0/0 | 5,162 | $0.000924 |
| 多 Agent 审查 | 3/3 (100%) | 3/3 | 1/1 | 3 | 0/0/0 | 17,042 | $0.002714 |

单 Agent 的 `SQLI-PY-01` 首轮生成了未闭合三引号导致 Python 语法检查失败，第二轮修复为参数化查询后通过；多 Agent 同次运行首轮全部通过（4B 输出存在随机性）。3 个正样本共触发 3 轮审查（9 次审查调用），4B 审查 Agent 仍全部返回 `{"findings": []}`，未误触发统一修复；Token 约为单 Agent 的 3.3 倍。与 M2 一致，多 Agent 抓住四门禁漏检的直接证据来自上面的确定性困难样本对比（真实 pytest 执行 Verifier），小模型审查召回率仍需更强模型验证。

Python 报告与看板：[单 Agent Mock 报告](docs/reports/m3_python_mock_single.md) · [多 Agent Mock 报告](docs/reports/m3_python_mock_multi.md) · [Python 困难样本对比（内置规则）](docs/reports/m3_single_vs_multi_python.md) · [Python 困难样本对比（真实 Semgrep）](docs/reports/m3_single_vs_multi_python_semgrep.md) · [真实模型 Python 单 Agent](docs/reports/m3_python_ollama_single.md) · [真实模型 Python 多 Agent](docs/reports/m3_python_ollama_multi.md)

```powershell
# Python 标准 Mock（单 Agent / 多 Agent）
python -m agent.cli --mode vuln --mock --project target-python-app --run-label m3_python_mock
python -m agent.cli --mode vuln --mock --multi-agent --project target-python-app --run-label m3_python_mock_multi

# Python 困难样本对比（内置规则 / 真实 Semgrep）
python -m agent.vuln.m2_benchmark --project target-python-app `
  --dataset agent/vuln/data/m3_hard_cases.json `
  --mock-fixtures agent/vuln/fixtures/mock_hard_python `
  --review-fixtures agent/vuln/fixtures/reviews_hard_python `
  --hidden-tests agent/vuln/fixtures/hidden_tests_python `
  --baseline-dir agent/vuln/fixtures/baseline_python `
  --rescan-engine builtin --label python

# Python 靶场回归测试
cd target-python-app; python -m pytest -q; cd ..
```

## 核心能力（单测生成，`test` 模式，原生支持 Spring Boot 3）

```
Spring Boot Project (pom.xml + src/main/java)
       │
       ▼
[1. Spring Profile & Context Extractor]
    - 自动识别 Spring Boot 版本、Mockito / AssertJ / MockMvc 依赖
    - 分类分层角色（@RestController / @Service / Plain），自动跳过入口类、纯仓储接口与 DTO
    - 支持同包、显式 import 及通配符 import（.*）跨包依赖提取，防编译幻觉
       │
       ▼
[2. Strategy-Aware LLM Generator]
    - @Service：生成无容器 Mockito 单元测试（@ExtendWith(MockitoExtension.class)）
    - @RestController：生成切片测试（@WebMvcTest + MockMvc + @MockBean）
       │
       ▼
[3. Static Anti-Fake-Pass Guard]
    - 识别 JUnit 5、AssertJ assertThat、Mockito verify、MockMvc .andExpect
    - 拦截仅打桩不验证（when without verify/assert）、assertTrue(true)、空 catch 与滥用 @SpringBootTest
       │
       ▼
[4. Maven Sandbox: mvn test-compile & mvn test + JaCoCo]
    - 提取精确 javac 报错行号、Surefire 失败堆栈与 JaCoCo 行/分支覆盖率
       │
       ▼
[5. Lightweight Mutation Verifier]
    - 注入单行变异体（含运算符、布尔返回值及 HttpStatus.CREATED -> OK），检验测试真实抓 Bug 能力
       │
       ▼
[6. Eval Reporter] 输出 Pass@1 vs Pass@K、覆盖率前后对比、Mutation Score 与成本报告
```

## 目录结构

- `agent/`：Python 调度与验证核心
  - `java_context.py`：`pom.xml` 画像探测、Spring 分层角色识别与跨包/通配符依赖抽取
  - `prompts.py`：面向普通类、`@Service`（Mockito）、`@RestController`（`@WebMvcTest`）的分层提示词
  - `anti_fake_pass.py`：静态防“假通过”与 Spring 切片测试规范门禁
  - `maven_sandbox.py`：Maven 编译/测试/Surefire/JaCoCo XML 解析器
  - `mutation_verifier.py`：轻量级隔离变异测试验证器
  - `llm_client.py`：零依赖 OpenAI 兼容客户端 + 覆盖 5 个类的 `MockLLMClient`
  - `orchestrator.py` & `reporter.py` & `cli.py`：闭环主控、报告生成与命令行入口
  - `vuln/`：漏洞修复子模块（告警解析、SARIF 多源接入、CWE 模板检索、内置/真实 Semgrep 复扫、自动 PoC 生成、补丁护栏、修复编排、人工采纳回填、评测报告、数据看板）；`vuln/data/owasp_java_benchmark_v2.json` 为 20 样本扩展基准，`owasp_python_samples.json` / `m3_hard_cases.json` 为 M3 Python 基准
  - `adapters/`：语言适配器接口与实现（`java_maven.py`、`python_pytest.py`、`python_sandbox.py`）
  - `multi_agent/`：M2 三审查 Agent、确定性 Verifier 与审查/统一修复 Prompt
- `templates/cwe_rules.json`：风险修复分级模板库（CWE-89 / 22 / 918 / 94 / 798 / 79 / 78 / 502 / 611 / 284 / 327 / 601 / 209 / 117）；`templates/cwe_rules_python.json` 为 Python 专用模板（CWE-89 / 78 / 22）
- `templates/semgrep_rules.yml`：与 14 类 CWE 对应的离线 Semgrep 规则集，可通过 `--semgrep-config` 替换为企业自有规则；`templates/semgrep_python_rules.yml` 为 Python 对应规则集
- `target-python-app/`：内置 Python / pytest 靶场工程（3 个漏洞模块、1 个误报模块、2 个困难样本模块与业务/安全测试）
- `target-java-app/`：内置 **Spring Boot 3.3.5 + Java 17 + Validation + Mockito + MockMvc + JaCoCo 0.8.12** 靶场工程
  - 领域层：`OrderPricingService`、`RetryPolicyEvaluator`、`UserAccountManager`
  - Spring Boot 分层：`BillingApplication`、`OrderController`（`@RestController`）、`OrderApplicationService`（`@Service`）、`OrderRepository`（接口）、`CreateOrderRequest`/`OrderResponse`（DTO）
  - 安全靶场：`com.example.security` 下 14 个 OWASP 漏洞样本 + 6 个误报负样本，每个样本配业务回归测试与带 `security-poc` 标签的 PoC 攻击测试；`owasp_java_samples.json` 的 7 样本子集保留给离线 Mock 演示
- `.claude/skills/vuln-repair/SKILL.md`：可复用的漏洞修复 Agent Skill 规范
- `.github/workflows/security-verify.yml`：构建、业务回归与漏洞修复基准的 CI 流水线
- `action.yml`：可复用的漏洞修复验证 composite action；`security-repair.yml` 为 PR 示例 workflow
- `docs/`：作品集展示材料（官方评测报告、评测看板、消融实验、Semgrep 复扫记录、CI 报告与 dashboard 截图）
- `tests/`：Python 核心模块单元测试

## 快速运行

### 1. 运行内置 `--mock` 闭环演示（无需 API Key）

演示模式下覆盖 5 个可测类，真实触发并拦截四类典型 AI 生成问题：
- `OrderPricingService`（`plain`）：第 1 轮编译幻觉 → 第 2 轮 `assertTrue(true)` 假通过 → 第 3 轮通过
- `RetryPolicyEvaluator`（`plain`）：第 1 轮直接通过（**Pass@1**）
- `UserAccountManager`（`plain`）：第 1 轮 Surefire 断言值写错 → 第 2 轮修复通过（**Pass@2**）
- `OrderApplicationService`（`service`）：第 1 轮仅 Mockito `when(...)` 打桩但无断言/verify 被拦截 → 第 2 轮使用 `@ExtendWith(MockitoExtension.class)` + `assertThat` + `verify` 通过
- `OrderController`（`controller`）：第 1 轮通过 `@WebMvcTest` + `MockMvc` 验证 201 / 400 / 200 / 404（**Pass@1**）

```powershell
python -m agent.cli --mock
```

### 2. 接入真实大模型跑任意 Spring Boot / Java 项目

```powershell
$env:OPENAI_API_KEY="your-api-key"
$env:OPENAI_BASE_URL="https://api.deepseek.com/v1"
$env:LLM_MODEL="deepseek-chat"

python -m agent.cli --project <你的SpringBoot项目路径> --max-retries 3
```

### 3. 运行 Python 单元测试

需先安装 `pytest`（`python -m pip install pytest`）。

```powershell
python -m pytest -q
# 或与 CI 一致的 unittest discovery
python -m unittest discover -s tests -v
```
