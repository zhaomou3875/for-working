# Java & Spring Boot Verify Agent — 单测生成与漏洞修复的确定性验证闭环系统

[![security-repair](https://github.com/zhaomou3875/for-working/actions/workflows/security-repair.yml/badge.svg)](https://github.com/zhaomou3875/for-working/actions/workflows/security-repair.yml)

本项目实现了一个 **Python 调度 + Java / Spring Boot / Maven 确定性沙箱验证** 的闭环系统，包含两条流水线：面向 AI 生成单测的质量验证（`test` 模式），以及面向 SAST 漏洞的自动修复与复扫验证（`vuln` 模式）。

## 项目成果

- **20 样本漏洞修复基准**：14 个真漏洞 Pass@1 `14/14`，6 个误报识别 `6/6`，破坏性修复率 `0%`，复扫消警率 `100%`，采纳率 `20/20`
- **真实 Semgrep 全量复扫**：20 样本正式评测切换到 `--rescan-engine semgrep` 后仍保持 Pass@1 `14/14`、误报 `6/6`、复扫消警率 `100%`
- **消融实验**：关闭 CWE 模板检索后 Pass@K 从 `100%` 降至 `20%`，验证模板检索对修复质量的贡献
- **工程化能力**：SARIF 多源接入、真实 Semgrep 复扫、自动 PoC 生成、人工采纳回填、GitHub Actions CI

![评测看板](docs/assets/dashboard.png)

[官方评测报告](docs/reports/official_20samples.md) · [评测看板](docs/reports/official_20samples_dashboard.html) · [Semgrep 20 样本报告](docs/reports/official_20samples_semgrep.md) · [Semgrep 看板](docs/reports/official_20samples_semgrep_dashboard.html) · [消融实验](docs/reports/ablation_no_templates.md) · [Semgrep 7 样本记录](docs/reports/semgrep_rescan_demo.md) · [CI 报告](docs/ci/ci_report.md)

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
  - `vuln/`：漏洞修复子模块（告警解析、SARIF 多源接入、CWE 模板检索、内置/真实 Semgrep 复扫、自动 PoC 生成、补丁护栏、修复编排、人工采纳回填、评测报告、数据看板）；`vuln/data/owasp_java_benchmark_v2.json` 为 20 样本扩展基准
- `templates/cwe_rules.json`：风险修复分级模板库（CWE-89 / 22 / 918 / 94 / 798 / 79 / 78 / 502 / 611 / 284 / 327 / 601 / 209 / 117）
- `templates/semgrep_rules.yml`：与 14 类 CWE 对应的离线 Semgrep 规则集，可通过 `--semgrep-config` 替换为企业自有规则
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

```powershell
python -m unittest discover -s tests -v
```
