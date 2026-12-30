# Java & Spring Boot Verify Agent 项目说明

> 版本：2026-12-30（含 M2 多 Agent 协同审查与 M3 Python/pytest 多语言扩展）  
> 定位：面向安全研发场景的 Java / Spring Boot 与 Python 漏洞修复、确定性验证闭环系统  
> 仓库：https://github.com/zhaomou3875/for-working

---

## 1. 项目概述

本项目是一个 **Python 调度 + Java/Maven 与 Python/pytest 确定性沙箱验证** 的研发工具，包含两条相互独立但共享底层验证能力的流水线：

1. **`test` 模式**：面向 AI 生成的 Java 单元测试，做编译、执行、防“假通过”和变异测试验证。
2. **`vuln` 模式**：面向 SAST 漏洞告警，完成漏洞修复、补丁生成和多门禁复扫验证。

本说明重点覆盖 `vuln` 模式，因为它是项目在安全研发岗位中的核心展示部分。

核心思想不是“让大模型直接修漏洞”，而是：

> **模型负责生成补丁，系统负责证明补丁真的修好了漏洞，并且没有破坏业务。**

---

## 2. 背景与问题

大模型生成代码已经进入日常研发流程，但在安全场景中，直接相信模型给出的“漏洞修复补丁”存在三个问题：

1. **假修复**：删除方法、返回固定值、修改测试、绕过扫描规则，表面上让 SAST 告警消失，但漏洞仍然存在。
2. **破坏业务**：为了消除告警改坏原有逻辑，编译通过但业务回归失败。
3. **不可复现**：修复结果依赖模型和提示词，无法稳定证明修复有效。

因此，本项目把漏洞修复拆成一条可审计、可回滚、可自动验证的工程流水线，并把“修复是否被采纳”建立在确定性门禁上，而不是建立在模型自评上。

---

## 3. 目标与岗位匹配

项目面向安全研发 / 应用安全 / 安全工具开发类岗位，重点体现以下能力：

- SAST 告警解析与多源扫描结果归一化（SARIF 2.1.0）
- 漏洞分析与根因描述（CWE、文件、行号、代码上下文）
- CWE 分级修复模板与安全编码知识沉淀
- LLM 补丁生成与提示词工程
- 编译、业务回归、SAST 复扫、PoC 攻击验证的确定性门禁
- 自动化评测、指标设计、数据看板和 CI 集成
- Python / Java 双语言工程能力

对应岗位 JD 中的关键词：**漏洞分析、漏洞修复、安全工具、自动化验证、AI 安全、研发效能**。

---

## 4. 系统架构

### 4.1 总体架构

```mermaid
flowchart LR
    A[SAST Alert / SARIF] --> B[告警解析与上下文定位]
    B --> C{误报判别}
    C -->|误报| D[NO_ACTION_NEEDED]
    C -->|真实漏洞| E[CWE 模板检索]
    E --> F[LLM 生成修复补丁]
    F --> G[补丁护栏]
    G --> H[四重确定性门禁]
    H --> H1[编译]
    H --> H2[业务回归]
    H --> H3[SAST 复扫]
    H --> H4[PoC 攻击验证]
    H --> I{全部通过?}
    I -->|否| J[结构化失败反馈]
    J --> F
    I -->|是| K[报告 + 数据看板]
```

### 4.2 漏洞修复流水线（vuln 模式）

完整流程：

1. **告警解析**：从样本清单或真实 SARIF 报告中读取 CWE、文件、行号、规则、消息和代码片段。
2. **误报判别**：判断告警是否为空警，如是则输出 `NO_ACTION_NEEDED`，不修改代码。
3. **CWE 模板检索**：按 CWE 和风险等级检索修复模板，给模型提供推荐安全 API、反模式和验证要求。
4. **补丁生成**：模型输出完整 Java 源文件；业务回归测试和 PoC 测试作为不可修改的验收契约进入 Prompt。
5. **补丁护栏**：静态检查方法签名保留、空实现、大规模改写、测试篡改等破坏性行为。
6. **四重门禁**：
   - `mvn test-compile` 编译
   - 原有 JUnit 业务回归测试
   - SAST 复扫（内置规则或真实 Semgrep）
   - PoC 攻击测试（漏洞基线上必须失败，修复后必须通过）
7. **失败反馈自修复**：任何门禁失败，把结构化错误精确回喂给模型，最多 K 轮重试。
8. **结果输出**：JSON / Markdown 报告 + 零依赖 HTML 数据看板。

### 4.3 单元测试生成流水线（test 模式）

```
Spring Boot Project
       │
       ▼
[1. Spring Profile & Context Extractor]
       │
       ▼
[2. Strategy-Aware LLM Generator]
       │
       ▼
[3. Static Anti-Fake-Pass Guard]
       │
       ▼
[4. Maven Sandbox: compile + test + JaCoCo]
       │
       ▼
[5. Lightweight Mutation Verifier]
       │
       ▼
[6. Eval Reporter]
```

主要能力：

- 自动识别 Spring Boot 版本、Mockito / AssertJ / MockMvc 依赖
- 按 `@RestController` / `@Service` / Plain 分类生成不同测试策略
- 静态拦截 `assertTrue(true)`、只有 Mockito 打桩没有断言、滥用 `@SpringBootTest` 等假通过写法
- 通过 Maven 沙箱执行编译、测试和 JaCoCo 覆盖率采集
- 通过单行变异体验证测试是否真的能抓住 Bug

---

## 5. 核心模块

### 5.1 告警解析与 SARIF 归一化

相关文件：

- `agent/vuln/alert_parser.py`：加载内置样本清单，回填告警代码行
- `agent/vuln/sarif_parser.py`：解析 SARIF 2.1.0
- `agent/vuln/models.py`：`VulnAlert`、`VulnSample`、`ScanFinding` 等数据模型

支持：

- CWE 从 `rule.properties.tags`、result tags、rule ID、message 中自动提取
- 严重级别从 SARIF `security-severity` 分数或 `level` 映射
- `file://` URI、Windows/Unix 路径归一化
- 从源码回读告警行片段

### 5.2 误报判别

样本清单中带有 `is_false_positive` 标记。对于误报样本，系统期望模型输出：

```text
NO_ACTION_NEEDED
```

评测指标中的“误报识别率”用负样本验证系统是否会“为了修而修”。当前 20 样本基准中包含 6 个误报负样本。

### 5.3 CWE 修复模板库

相关文件：

- `templates/cwe_rules.json`
- `agent/vuln/rule_templates.py`

每个模板包含：

- CWE 编号、风险等级、标题
- 根因描述
- 推荐安全 API
- 反模式约束
- 修复策略
- 业务不变量
- 安全验证要求

覆盖的 14 类 CWE 见附录 A。

### 5.4 补丁生成与补丁护栏

相关文件：

- `agent/vuln/prompts.py`
- `agent/vuln/patch_guard.py`

Prompt 会携带：

- 告警信息与代码位置
- CWE 修复模板
- 完整漏洞源码
- 业务回归测试源码（不可修改的验收契约）
- PoC 攻击测试源码（不可修改的验收契约）

补丁护栏拦截：

- 删除或改写公共 / 受保护方法签名
- 空实现、固定返回常量
- 大范围无关重写
- 修改业务测试或 PoC 测试
- 未实际改变文件的空补丁

### 5.5 四重确定性门禁

| 门禁 | 作用 | 失败后的反馈 |
| :--- | :--- | :--- |
| 编译 | 排除语法、类型、依赖幻觉 | javac 错误行号、列号和出错代码 |
| 业务回归 | 保证修复不破坏原有功能 | Surefire 失败方法、断言消息、堆栈 |
| SAST 复扫 | 保证目标 CWE 规则清零 | 规则 ID、行号、命中原因、证据代码 |
| PoC 攻击验证 | 证明漏洞攻击被真正阻断 | 失败测试方法、断言消息、堆栈 |

只有四关全部通过，补丁才会被标记为通过并进入采纳统计。

### 5.6 失败反馈与自修复

每次门禁失败都会生成结构化反馈，重新构造 Prompt，让模型在下一轮修复。最多尝试 `--max-retries` 轮。评测同时记录：

- Pass@1：第一轮是否通过
- Pass@K：K 轮内是否最终通过
- 每次尝试的耗时、Token、成本
- 每次失败的阶段与错误详情

### 5.7 自动 PoC 生成

相关文件：

- `agent/vuln/poc_generator.py`

新增 `--generate-poc` 选项后：

1. LLM 根据漏洞源码、根因、CWE 模板和业务测试生成 JUnit 5 PoC 测试；
2. 测试必须带 `@Tag("security-poc")`；
3. 系统先在**漏洞基线**上编译并运行该测试；
4. 只有当测试在漏洞基线上失败（说明攻击确实生效），才认为它是有效 PoC；
5. 有效 PoC 会作为修复后的验收契约使用；
6. 如果测试在漏洞基线上直接通过，系统会带反馈要求模型重新生成。

### 5.8 真实 Semgrep 复扫

相关文件：

- `agent/vuln/semgrep_scanner.py`
- `templates/semgrep_rules.yml`

`--rescan-engine semgrep` 会调用真实 Semgrep CLI：

1. 对目标 Java 源文件执行 Semgrep；
2. 输出 SARIF；
3. 复用 `sarif_parser.py` 归一化；
4. 过滤目标 CWE 的命中；
5. 与内置 `builtin` 规则引擎共同构成可切换复扫机制。

内置 14 条 Semgrep 规则覆盖当前基准的 14 类 CWE。真实项目可通过 `--semgrep-config` 指向企业自己的规则集。

### 5.9 报告与数据看板

相关文件：

- `agent/vuln/reporter.py`
- `agent/vuln/dashboard.py`

输出：

- `reports/vuln_eval_report*.json`：机器可读完整结果与每条尝试轨迹
- `reports/vuln_eval_report*.md`：人类可读评测报告
- `reports/dashboard*.html`：零依赖单页看板，可直接双击打开

核心指标：

- Pass@1 / Pass@K
- 误报识别率
- 破坏性修复率
- 复扫消警率
- 采纳率
- 平均尝试次数、Token、耗时
- 人工评审 / 人工采纳率

### 5.10 人工采纳回填

相关文件：

- `agent/vuln/review.py`

`--review-file` 支持读取人工评审结果，在报告中区分：

- 门禁自动采纳（`adoption_source=gate`）
- 人工评审采纳（`adoption_source=manual`）

示例：

```json
{
  "reviews": {
    "SQLI-01": {
      "adopted": true,
      "reviewer": "security-team",
      "note": "merged in PR"
    }
  }
}
```

---

## 6. 数据与评测

### 6.1 基准设计

- `agent/vuln/data/owasp_java_samples.json`：7 样本基础集（5 个真漏洞 + 2 个误报）
- `agent/vuln/data/owasp_java_benchmark_v2.json`：20 样本扩展集（14 个真漏洞 + 6 个误报）

每个真漏洞样本包含：

- 漏洞源码
- 业务回归测试
- PoC 攻击测试
- CWE 编号、严重级别、告警信息
- 根因描述

### 6.2 评测口径

- **Pass@1**：漏洞样本第一轮是否通过全部门禁
- **Pass@K**：漏洞样本在最多 K 轮内是否通过全部门禁
- **误报识别率**：误报负样本中正确输出 `NO_ACTION_NEEDED` 的比例
- **破坏性修复率**：修复导致业务回归失败的样本比例
- **复扫消警率**：修复后目标 CWE 规则清零的比例
- **采纳率**：通过全部门禁且补丁改动在阈值内的样本比例

### 6.3 正式评测结果

| 配置 | Pass@1 | Pass@K | 误报识别率 | 破坏性修复率 | 采纳率 |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Mock（7 样本，确定性夹具） | 20% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板（7 样本首轮） | 80% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板（20 样本扩展） | 100% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` + CWE 模板 + 真实 Semgrep 复扫（20 样本） | 100% | 100% | 100% | 0% | 100% |
| `qwen3-vl:4b` 裸 Prompt（7 样本消融） | 20% | 20% | 100% | 0% | 42.86% |

20 样本正式评测（本地 Ollama `qwen3-vl:4b`）：

- 真漏洞：Pass@1 `14/14`，Pass@K `14/14`
- 误报识别：`6/6`
- 破坏性修复率：`0%`
- 复扫消警率：`100%`
- 采纳率：`20/20`
- Token：29,233，平均 11.31 秒/样本

真实 Semgrep 复扫版本：

- 同样 Pass@1 `14/14`、误报 `6/6`、复扫消警率 `100%`
- Token：26,087，平均 19.73 秒/样本

### 6.4 消融实验

关闭 CWE 模板检索后，7 样本裸 Prompt 的 Pass@K 从 `100%` 下降到 `20%`。这说明：

- 单靠通用 Prompt 很难稳定修复多种 CWE；
- CWE 分级模板检索和安全 API 约束对修复质量有显著贡献。

### 6.5 证据文件

- [官方 20 样本评测报告](reports/official_20samples.md)
- [官方 20 样本看板](reports/official_20samples_dashboard.html)
- [Semgrep 20 样本正式报告](reports/official_20samples_semgrep.md)
- [Semgrep 20 样本看板](reports/official_20samples_semgrep_dashboard.html)
- [消融实验报告](reports/ablation_no_templates.md)
- [CI 报告](ci/ci_report.md)

---

## 7. 工程化与 CI

### 7.1 GitHub Action

仓库根目录的 `action.yml` 是一个 composite action，支持输入：

- `mode`：`test` 或 `vuln`
- `project-path`
- `dataset`
- `max-retries`
- `mock`
- `run-label`
- `review-file`
- `sast-report`
- `rescan-engine`：`builtin` 或 `semgrep`
- `semgrep-config`
- `generate-poc`

选择 `rescan-engine=semgrep` 时，Action 会自动安装 Semgrep。

### 7.2 PR 工作流

`.github/workflows/security-repair.yml` 提供 PR 触发的离线演示：

- 使用 `mock: "true"`，无需模型密钥
- 上传 `vuln_eval_report_ci.json`、`vuln_eval_report_ci.md`、`dashboard_ci.html` 作为 CI artifact
- CI 运行结果：7 样本 Pass@K `5/5`、误报识别 `2/2`、复扫消警率 `100%`

### 7.3 测试

- Python 单元测试：141 项通过（含 35 个子测试），覆盖 Java/Python 适配器、多 Agent 审查与 Verifier、SARIF 解析、内置/Semgrep 复扫、PoC 生成、补丁护栏、规则模板与 M3 基准
- Python 靶场测试：`target-python-app` 业务回归测试 9 项通过；安全测试在漏洞基线上失败、修复后通过
- Java 测试：完整 Maven 测试套件通过；Java 标准 Mock 与困难样本基准指标在 M3 后保持不变
- Semgrep 规则：Java 14 类与 Python 3 类规则配置校验通过
- GitHub Actions：工作流 YAML 校验通过

---

## 8. 快速开始

### 8.1 环境要求

- Python 3.12+
- pytest（运行 Python 适配器与 M3 测试：`python -m pip install pytest`）
- Java 17
- Maven 3.9+
- 可选：Ollama（本地模型）或任意 OpenAI 兼容模型 API
- 可选：Semgrep（真实复扫引擎）

### 8.2 离线 Mock 演示

```powershell
python -m agent.cli --mode vuln --mock
```

### 8.3 单样本演示

```powershell
python -m agent.cli --mode vuln --mock --sample SQLI-01
```

### 8.4 真实模型评测

```powershell
$env:OPENAI_API_KEY="ollama"
$env:OPENAI_BASE_URL="http://127.0.0.1:11434/v1"
$env:LLM_MODEL="qwen3-vl:4b"
python -m agent.cli --mode vuln `
  --dataset agent/vuln/data/owasp_java_benchmark_v2.json `
  --max-retries 3 `
  --run-label ollama_qwen3vl4b_20samples
```

### 8.5 真实 Semgrep 复扫

```powershell
python -m pip install semgrep
python -m agent.cli --mode vuln --mock --sample SQLI-01 --rescan-engine semgrep --run-label semgrep_demo
```

### 8.6 自动 PoC 生成

```powershell
python -m agent.cli --mode vuln --sample SQLI-01 --generate-poc --max-retries 3 --run-label poc_generated
```

### 8.7 归一化真实 SARIF 报告

```powershell
python -m agent.cli --mode vuln --sast-report reports/semgrep.sarif --project target-java-app
```

### 8.8 运行测试

```powershell
python -m pytest -q
# 或与 CI 一致的 unittest discovery
python -m unittest discover -s tests -v
```

---

## 9. 目录结构

```text
.
├── agent/
│   ├── cli.py                     # CLI 入口
│   ├── llm_client.py              # OpenAI 兼容客户端与 Mock 客户端
│   ├── maven_sandbox.py           # Maven 编译 / 测试 / Surefire / JaCoCo 解析
│   ├── orchestrator.py            # test 模式闭环
│   ├── adapters/                  # 语言适配器（JavaMavenAdapter / PythonPytestAdapter / PythonPytestSandbox）
│   ├── multi_agent/               # 并行审查 Agent、确定性 FindingVerifier、统一修复 Prompt
│   └── vuln/
│       ├── alert_parser.py        # 样本告警解析
│       ├── sarif_parser.py        # SARIF 2.1.0 解析
│       ├── semgrep_scanner.py     # 真实 Semgrep CLI 复扫适配
│       ├── security_scanner.py    # Java 内置轻量 SAST 规则
│       ├── python_security_scanner.py  # Python 内置轻量 SAST 规则
│       ├── rule_templates.py      # CWE 模板检索
│       ├── prompts.py             # 修复 Prompt 构造
│       ├── patch_guard.py         # 补丁护栏
│       ├── poc_generator.py       # 自动 PoC 生成与基线校验
│       ├── orchestrator.py        # vuln 模式修复闭环
│       ├── reporter.py            # 评测报告
│       ├── dashboard.py           # 零依赖 HTML 看板
│       ├── review.py              # 人工采纳回填
│       └── data/                  # Java 7/20 样本、Python 标准与困难样本清单
├── templates/
│   ├── cwe_rules.json             # Java 14 类 CWE 修复模板
│   ├── cwe_rules_python.json      # Python 3 类 CWE 修复模板
│   ├── semgrep_rules.yml          # Java 14 条离线 Semgrep 规则
│   └── semgrep_python_rules.yml   # Python 3 条离线 Semgrep 规则
├── target-java-app/               # Spring Boot 3.3.5 + Java 17 靶场工程
├── target-python-app/             # Python 3.12 + pytest 靶场工程
├── tests/                         # Python 单元测试
├── docs/                          # 评测报告、看板、项目说明
├── action.yml                     # GitHub composite action
└── .github/workflows/             # CI 工作流
```

---

## 10. 局限性与后续工作

### 10.1 当前局限

1. **基准是自建的 20 个样本**，不能替代生产环境真实仓库的评测；`14/14` 只代表当前受控样本集。
2. **目前聚焦 Java / Spring Boot / Maven**，不支持 Gradle、多模块大型工程或其他语言。
3. **补丁粒度为单文件整文件替换**，跨文件漏洞修复尚未实现。
4. **自动 PoC 生成依赖 LLM 能力**，已通过“漏洞基线必须失败”的校验避免无效 PoC，但不能保证覆盖所有攻击面。
5. **内置 Semgrep 规则是基准规则**，真实项目应通过 `--semgrep-config` 接入企业规则集。
6. **人工评审仍是 JSON 回填**，没有评审 UI 和审批流。
7. **本地 4B 模型的成本 / 延迟数据**不具备云端大模型的可比性。

### 10.2 后续方向

- 接入真实企业仓库和真实 SAST 规则集，做增量告警评测
- 支持 Gradle / 多模块 / 跨文件补丁
- 增加 PoC 自动生成的 CWE 覆盖和攻击变异
- 增加人工评审 UI 与 PR 评论机器人
- 扩大样本规模，做多次重复实验和置信区间统计
- 对比 Qwen / DeepSeek / GPT / Claude 等不同模型的修复效果

---

## 11. 面试讲解要点

### 11.1 一句话介绍

> 这是一个 Java / Spring Boot 漏洞修复 Agent，核心不是让模型直接改代码，而是用编译、业务回归、SAST 复扫和 PoC 攻击四重确定性门禁，证明补丁真的修好了漏洞且没有破坏业务。

### 11.2 两分钟讲解顺序

1. **问题**：LLM 生成的漏洞补丁容易“假修复”，删方法、写死返回值、绕过扫描器。
2. **方案**：告警解析 → CWE 模板 → 补丁生成 → 补丁护栏 → 四重门禁 → 失败反馈自修复。
3. **结果**：20 样本、14 类 CWE，Pass@1 `14/14`、误报 `6/6`、破坏性修复率 `0%`、复扫消警率 `100%`。
4. **工程化**：SARIF 接入、真实 Semgrep 复扫、自动 PoC 生成、GitHub Action + PR CI。

### 11.3 关键设计取舍

- **为什么不能只看 SAST 复扫？** 复扫只能说明规则没命中，不能证明漏洞真实可利用路径被阻断，也不能证明业务没被改坏。
- **为什么要业务回归？** 防止模型为了消警破坏原有功能。
- **为什么要 PoC？** 让“漏洞被利用”成为可执行事实，而不是主观判断。
- **为什么要 CWE 模板？** 不同漏洞类型的安全修复方式差异很大，模板让模型有明确的 API 和反模式约束；消融实验证明模板关闭后 Pass@K 从 100% 降到 20%。
- **为什么多 Agent 审查还要确定性 Verifier？** 审查 Agent 天然会提出大量意见，若直接全部照改会引入噪声甚至回归；Verifier 要求每条发现都附带能在候选补丁上失败的复现测试或可复现的 SAST 规则命中，只有 `verified` 问题才进入统一修复，`advisory`/`rejected` 只记录不阻塞。

---

## 12. M2 多 Agent 协同审查扩展

### 12.1 要解决的问题

单 Agent 闭环的接受条件由四重门禁定义，本质上是对**已有测试与规则的确定性验收**：如果模型给出的补丁足够“像修复”，能通过编译、业务回归、SAST 复扫和既有 PoC，它就会被接受；但既有测试可能没有覆盖真正的根因（例如只拦截 `..` 却放过绝对路径、只做 IPv4 黑名单却放过 `[::1]`）。这类补丁不是误报，而是**测试集之外的残余漏洞**。

M2 借鉴代码审查多 Agent 的思路，但明确边界：

> 审查 Agent 几乎总能提出意见；意见本身不产生修改权限。只有被确定性 Verifier 用可执行测试或 SAST 规则复现的问题（`verified`）才进入统一修复。

### 12.2 流程与组件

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

- `agent/multi_agent/reviewers.py`：三个独立审查 Agent 通过 `ThreadPoolExecutor` 并行执行，输入同一份只读 `ReviewRequest`（候选源码、候选 diff、既有业务/安全测试、CWE 模板），相互不可见。`LLMReviewAgent` 解析严格 JSON，单 Agent 调用异常或 JSON 不合法只记录 `review_agent_errors`，不影响其他 Agent；`FixtureReviewAgent` 支持离线确定性演示。
- `agent/multi_agent/verifier.py`：`FindingVerifier` 不调用 LLM。对 `security_test` / `regression_test`：
  1. 将审查 Agent 提供的 JUnit 5 测试写入适配器声明的测试路径；若路径已存在则拒绝覆盖。
  2. 调用 `adapter.compile_or_syntax_check()`；测试编译失败 → `rejected`。
  3. 调用 `adapter.run_poc()` 在**当前候选补丁**上运行：测试失败且有失败详情 → `verified`；测试通过（问题未复现）→ `rejected`；未真正执行 → `rejected`。
  4. `finally` 清理临时测试文件。
  对 `sast_rule`：调用 `adapter.run_sast()` 复现目标 CWE/规则，命中 → `verified`，否则 `rejected`。没有任何可执行证据的发现保持 `advisory`。
- `agent/multi_agent/prompts.py`：`build_review_prompt` 构造审查输入；`build_review_fix_prompt` 将本轮所有 `verified` 问题合并成统一修复 Prompt，连同验证失败详情、原漏洞基线、当前候选与验收测试一起交给模型。
- `agent/vuln/state.py`：`RepairState` 是轮次之间共享的唯一黑板，保存 `round`、`candidate_diff`、`gate_results`、`verified_issues`、`advisory_notes`、`rejected_findings`、`budget_left`；`ReviewFinding` 带 `status`（`verified`/`advisory`/`rejected`）、`verification_kind`、`verdict_reason` 等字段。
- `agent/adapters/`（M1 抽取，M3 扩展）：`LanguageAdapter` 定义 `detect` / `compile_or_syntax_check` / `run_tests` / `run_sast` / `run_poc` / `sandbox` 六个方法；现有 `JavaMavenAdapter` 与 `PythonPytestAdapter` 两个实现，Verifier/审查/修复编排只依赖该抽象与 `LanguageProfile`。
- `agent/vuln/orchestrator.py`：在四重门禁全部通过后运行审查面板与 Verifier；若存在 `verified` 问题，当前候选记为 `stage_reached=review_verification`（`passed=False`），进入统一修复分支；预算耗尽仍存在 `verified` 问题时标记 `needs_human=True` 并回滚基线；否则记录 `PASSED`（可附带 `advisory`/`rejected` 统计）。`review_rounds`、`review_findings`、`review_agent_errors`、`repair_state` 写入评测结果。
- `agent/vuln/reporter.py` / `dashboard.py`：汇总 `review_rounds_total`、`review_total_findings`、三态计数、`needs_human_count`、每个审查 Agent 的 `proposed/verified/advisory/rejected/precision_pct`，并在 Markdown 报告、终端摘要与看板中展示。

### 12.3 困难样本基准与结果

`agent/vuln/data/m2_hard_cases.json` 包含两个候选补丁（`agent/vuln/fixtures/mock_hard_cases/`），它们在单 Agent 模式下都能通过四重门禁，但被隐藏 PoC 攻破：

| 样本 | 单 Agent 四重门禁 | 单 Agent 隐藏 PoC | 多 Agent 四重门禁 | 多 Agent 隐藏 PoC | 多 Agent 审查结果 |
| :--- | :---: | :---: | :---: | :---: | :--- |
| `PATH-01`（CWE-22） | PASS | FAIL（绝对路径绕过） | PASS | PASS | 2 轮：第 1 轮 `verified`，第 2 轮 `rejected`（已修复） |
| `SSRF-01`（CWE-918） | PASS | FAIL（IPv6 `[::1]` 回环绕过） | PASS | PASS | 2 轮：第 1 轮 `verified`，第 2 轮 `rejected`（已修复） |

`agent/vuln/m2_benchmark.py` 分别运行单 Agent 与多 Agent，并用修复循环不可见的隐藏 JUnit 测试对最终补丁做独立验收：`builtin` 与真实 `semgrep` 引擎下结果一致——单 Agent 四门禁 2/2、隐藏 PoC 0/2；多 Agent 四门禁 2/2、隐藏 PoC 2/2；审查发现 2 verified / 0 advisory / 2 rejected。标准 7 样本 Mock 基准的单 Agent 指标保持不变（Pass@1 1/5、Pass@K 5/5、误报 2/2、14,482 tokens、$0.002951），确认 M2 接入未改变单 Agent 行为。

真实模型补充记录（2026-12-30，本机 Ollama `qwen3-vl:4b` + 内置复扫引擎，20 样本扩展基准）：

| 配置 | Pass@1 | Pass@K | 误报识别 | 审查轮次 | 审查发现 V/A/R | Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent 基线（同日） | 13/14 | 13/14 | 6/6 | 0 | 0/0/0 | 29,697 |
| 多 Agent 审查 | 12/14 | 13/14 | 6/6 | 13 | 0/0/0 | 94,372 |

两次运行都在 `SECRET-01` 上连续 3 次生成编译不通过（多 Agent 分支该样本未进入审查），属于 4B 模型生成波动；多 Agent 分支的 `SPEL-01` 首轮编译失败、第二轮通过，因此 Pass@1 少 1 个样本而 Pass@K 一致。13 个通过四门禁的正样本触发 13 轮审查（39 次审查调用），4B 审查 Agent 均返回 `{"findings": []}`，未误触发统一修复，Token 约为单 Agent 的 3.2 倍。该结果同时说明：小模型审查偏保守，当前“抓住四门禁漏检”的直接证据来自确定性困难样本对比（由真实 Maven 执行 Verifier），真实模型审查召回率仍需要更强模型验证。

### 12.4 命令与产物

| 场景 | 命令 |
| :--- | :--- |
| 困难样本对比（内置规则） | `python -m agent.vuln.m2_benchmark --rescan-engine builtin --label mock` |
| 困难样本对比（真实 Semgrep） | `python -m agent.vuln.m2_benchmark --rescan-engine semgrep --label mock_semgrep` |
| 标准基准多 Agent Mock | `python -m agent.cli --mode vuln --mock --multi-agent --run-label multi_mock` |
| 真实模型多 Agent | `python -m agent.cli --mode vuln --multi-agent --dataset agent/vuln/data/owasp_java_benchmark_v2.json --rescan-engine semgrep --run-label ollama_multi` |
| M2 单元测试 | `python -m pytest -q tests/test_multi_agent_*.py tests/test_m2_benchmark.py tests/test_vuln_state.py` |

对比报告写入 `reports/m2_single_vs_multi*.json/.md`；多 Agent 评测沿用 `reports/vuln_eval_report*.json/.md` 与 `reports/dashboard*.html`，额外包含审查轮次、三态发现、审查 Agent 错误与共享状态快照。

---

## 13. M3 Python / pytest 多语言扩展

### 13.1 目标与设计取舍

M1 的 `LanguageAdapter` 与 M2 的多 Agent 审查/Verifier 只有在接入第二种真实语言后才能证明不是“Java 专用重构”。M3 的目标是：**保持同一套修复闭环、同一套四重门禁语义、同一套审查与 Verifier 边界，只替换语言适配层和语言相关 Prompt/模板**。

不把 Python 简化成“只跑一条 pytest 命令”的原因：

- Python 没有编译阶段，但语法错误需要在验证前拦截；`ast.parse` 语法检查与运行测试分离，保持门禁分层。
- pytest 的 collection/import 错误在 JUnit XML 里同样显示为 `<error>`；若不区分，审查 Agent 写一个导入不存在模块的测试就能伪造 `verified`。M3 在解析层标记 `CollectionError`，Verifier 明确拒绝。
- 不同语言的测试引用形态不同：Java 是 `com.example.XxxReviewTest`，Python 是 `tests.test_xxx_review_test` 或 `tests/test_xxx.py`。适配器负责归一化/推断，Verifier 只保留通用点分引用校验与路径穿越防护。
- CWE 修复模板必须跟语言匹配：同样的 CWE-89，Java 推荐 `PreparedStatement`，Python 推荐 `sqlite3.Connection.execute(?, params)` 与 `ORDER BY` 白名单。

### 13.2 组件变化

- **`agent/adapters/python_sandbox.py`**：`PythonPytestSandbox` 提供：
  - `syntax_check()`：子进程用 `ast.parse` 逐文件检查（排除 `.venv`、`__pycache__` 等），返回现有 `CompileErrorDetail` 结构；
  - `run_test()`：以 `sys.executable -m pytest --junitxml=...` 运行指定测试文件，解析 `<failure>`/`<error>` 为 `TestFailureDetail`，禁用 pytest cache 并设置 `PYTHONDONTWRITEBYTECODE=1` 避免污染靶场；
  - `parse_pytest_junit_failures()`：把 collection failure 标记为 `CollectionError`。
- **`agent/adapters/python_pytest.py`**：`PythonPytestAdapter` 实现六个接口方法，提供：
  - `detect()`：`pyproject.toml` 或 `pytest.ini`；
  - 内置 `PythonSecurityScanner` 与可选真实 `SemgrepScanner`（默认规则 `templates/semgrep_python_rules.yml`）；
  - `PYTHON_LANGUAGE_PROFILE`（修复系统提示词、pytest 审查契约、统一修复输出格式）与 `PYTHON_POC_PROFILE`（pytest PoC 路径、dotted 引用、契约模板）；
  - `normalize_test_reference()`、`infer_test_reference()`、`extract_source_code()`（用 `extract_python_code` 按 `python` 围栏提取，避免 Java `extract_java_code` 按 `}` 截断 Python 代码）与 `patch_guard_issues()`（调用 `check_python_patch`）。
- **`agent/adapters/__init__.py`**：`create_adapter()` 按项目文件自动路由 Java/Python，未知项目抛出明确错误；`orchestrator` 默认使用它。
- **语言无关 Prompt**：`agent/adapters/base.py` 定义 `LanguageProfile`，`agent/vuln/prompts.py` 与 `agent/multi_agent/prompts.py` 按 profile 选择代码围栏、语言标签、审查规则与统一修复指令；`ReviewerSpec` 的焦点描述改为框架中立的 “executable security_test for the project's test framework”。
- **Verifier 的 Python 路径**：`FindingVerifier` 通过适配器完成引用归一化、测试路径定位与 pytest 执行；`CollectionError` 被拒为 “failed to collect or import”，不会触发统一修复；临时测试文件无论成败都会清理，已有测试文件不覆盖。
- **Python 专用资产**：
  - `agent/vuln/python_security_scanner.py`：内置 CWE-89/78/22 规则；
  - `templates/cwe_rules_python.json`：CWE-89/78/22 的 Python 修复模板；
  - `templates/semgrep_python_rules.yml`：真实 Semgrep 的 Python 规则；
  - `target-python-app/`：`sql_service.py`、`command_service.py`、`file_service.py`、`safe_lookup.py`、`report_service.py`、`order_repository.py` 与对应 pytest 业务/安全测试；
  - `agent/vuln/data/owasp_python_samples.json`（3 真漏洞 + 1 误报）与 `m3_hard_cases.json`（2 困难样本）；
  - `agent/vuln/fixtures/baseline_python/`、`mock_python/`、`reviews_python/`、`mock_hard_python/`、`reviews_hard_python/`、`hidden_tests_python/`。
- **默认资产按语言选择**：`VulnRepairOrchestrator` 在未显式传入路径时，根据适配器语言自动选择 Python 数据集、模板、基线夹具、Mock 夹具与审查夹具；`--project target-python-app --mock` 即可离线运行，无需额外参数。

### 13.3 Python 标准 4 样本结果（Mock）

| 配置 | Pass@1 | Pass@K | 误报识别 | 破坏性修复率 | 复扫消警率 | 采纳率 | 平均尝试 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent（4 样本） | 1/3 (33.33%) | 3/3 (100%) | 1/1 (100%) | 0% | 100% | 100% | 1.67 |
| 多 Agent（4 样本） | 1/3 (33.33%) | 3/3 (100%) | 1/1 (100%) | 0% | 100% | 100% | 1.67 |

- 单 Agent：`SQLI-PY-01` 首轮仅做单引号替换、仍被内置/Semgrep 规则命中，第二轮改为参数化查询通过；`CMDI-PY-01` 首轮保留 `shell=True` 被复扫拦截，第二轮改为 `subprocess.run([sys.executable, ...])` 通过；`PATH-PY-01` 首轮加入 `resolve()` + `relative_to()` 通过；`FP-SQL-PY-01` 返回 `NO_ACTION_NEEDED`。
- 多 Agent Mock：3 个正样本通过门禁后触发 3 轮审查，`regression_compatibility` 给出 1 条缺少可执行复现的 advisory 建议，Verifier 保持其为 advisory，不阻塞接受；离线夹具不消耗真实审查 Token。

### 13.4 Python 困难样本：单 Agent 四门禁 vs 多 Agent 协同

| 模式 | 四重门禁通过 | 隐藏 PoC 通过 | 有效修复（门禁 + 隐藏 PoC） | 平均尝试 | 审查轮次 | 审查发现 V/A/R | Tokens |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent（builtin / semgrep） | 2/2 | 0/2 | 0/2 | 1.0 | 0 | 0/0/0 | 1,896 |
| 多 Agent（builtin / semgrep） | 2/2 | 2/2 | 2/2 | 2.0 | 4 | 2/0/2 | 4,473 |

- `PY-HARD-PATH-01`：候选补丁用 `".." in name` 做黑名单并调用 `resolve()`，骗过业务测试、`../secret.txt` PoC 与内置/Semgrep 复扫（内置规则将 `resolve()` 视为已有路径处理），但绝对路径仍可读取基础目录外文件；`security_semantic` 给出 pytest 复现测试，Verifier 在当前候选上真实执行失败 → `verified` → 统一修复补上 `target.relative_to(base)`。
- `PY-HARD-SQL-01`：候选补丁参数化 `status`，但对 `sort_column` 只用 `";" in sort_column` 黑名单，并用 `" ".join(["ORDER BY", sort_column])` 拼接规避单行规则，骗过业务测试、分号 PoC 与复扫；`adversarial_poc` 给出 `(CASE WHEN 1=1 THEN id ELSE amount END)` 的 pytest 复现测试，Verifier 运行后候选接受了非法表达式而失败 → `verified` → 统一修复改为 `ALLOWED_SORT_COLUMNS` 白名单映射。
- 第二轮审查中，修复后的候选让同一复现测试通过，Verifier 判 `rejected` 并清理临时测试文件。内置规则与真实 Semgrep 引擎结果一致；`agent/vuln/m2_benchmark.py` 已按适配器语言自动选择基线目录与隐藏测试文件扩展名，Python 报告落盘为 `reports/m3_single_vs_multi_python*.json/.md`。

### 13.5 真实模型 Python 4 样本记录（2026-12-30）

本机 Ollama `qwen3-vl:4b` + 内置复扫引擎：

| 配置 | Pass@1 | Pass@K | 误报识别 | 审查轮次 | 审查发现 V/A/R | Tokens | 成本估算 | 平均耗时 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| 单 Agent 基线 | 2/3 (66.67%) | 3/3 | 1/1 | 0 | 0/0/0 | 5,162 | $0.000924 | 12.69s |
| 多 Agent 审查 | 3/3 (100%) | 3/3 | 1/1 | 3 | 0/0/0 | 17,042 | $0.002714 | 7.57s |

单 Agent 的 `SQLI-PY-01` 首轮生成未闭合三引号，被 Python 语法检查拦截并反馈精确行号，第二轮改为参数化查询通过；多 Agent 同次运行首轮全部通过，反映 4B 模型输出随机性。3 个正样本共触发 3 轮审查（9 次审查调用），4B 审查 Agent 全部返回 `{"findings": []}`，未误触发统一修复；Token 约为单 Agent 的 3.3 倍。与 M2 的结论一致：**小模型审查偏保守，多 Agent “抓住四门禁漏检”的直接证据来自确定性困难样本对比（由真实 pytest 执行 Verifier）**。

### 13.6 回归与边界

- Python 全量单元测试：`python -m pytest -q` 共 141 项测试（含 M3 新增 39 项及子测试）全部通过；`target-python-app` 业务测试与安全测试基线分别验证（业务 9/9 通过；安全测试在漏洞基线上全部失败，修复后全部通过）。
- Java 回归：Java 7 样本标准 Mock 指标保持不变（Pass@1 1/5、Pass@K 5/5、误报 2/2）；Java 困难样本对比保持单 Agent 隐藏 PoC 0/2、多 Agent 2/2；Java 原有 Prompt 输出保持 `java` 围栏与 JUnit 5 语义。
- 已知边界：Python 内置规则和 Semgrep 规则目前覆盖 CWE-89/78/22 三类（Java 侧仍为 14 类）；Python 语法检查只做 `ast.parse`，不做模块导入检查；真实模型审查召回率仍受 4B 模型能力限制。新增语言仍需实现六方法适配器、语言 profile、CWE 模板与靶场样本。

### 13.7 命令与产物

| 场景 | 命令 |
| :--- | :--- |
| Python 标准 Mock 单 Agent | `python -m agent.cli --mode vuln --mock --project target-python-app --run-label m3_python_mock` |
| Python 标准 Mock 多 Agent | `python -m agent.cli --mode vuln --mock --multi-agent --project target-python-app --run-label m3_python_mock_multi` |
| Python 困难样本（内置规则） | `python -m agent.vuln.m2_benchmark --project target-python-app --dataset agent/vuln/data/m3_hard_cases.json --mock-fixtures agent/vuln/fixtures/mock_hard_python --review-fixtures agent/vuln/fixtures/reviews_hard_python --hidden-tests agent/vuln/fixtures/hidden_tests_python --baseline-dir agent/vuln/fixtures/baseline_python --rescan-engine builtin --label python` |
| Python 困难样本（真实 Semgrep） | 同上，将 `--rescan-engine builtin` 改为 `--rescan-engine semgrep --label python_semgrep` |
| Python 靶场业务/安全测试 | `cd target-python-app && python -m pytest -q` |
| Python Semgrep 规则单独验证 | `semgrep scan --config templates/semgrep_python_rules.yml target-python-app/app` |

证据文件：[Python Mock 单 Agent 报告](reports/m3_python_mock_single.md) · [Python Mock 多 Agent 报告](reports/m3_python_mock_multi.md) · [Python 困难样本对比（builtin）](reports/m3_single_vs_multi_python.md) · [Python 困难样本对比（Semgrep）](reports/m3_single_vs_multi_python_semgrep.md) · [真实模型单 Agent](reports/m3_python_ollama_single.md) · [真实模型多 Agent](reports/m3_python_ollama_multi.md)。

---

## 附录 A：14 类 CWE

| CWE | 类型 |
| :--- | :--- |
| CWE-89 | SQL 注入 |
| CWE-22 | 路径遍历 |
| CWE-918 | 服务端请求伪造（SSRF） |
| CWE-94 | 代码注入 / SpEL 注入 |
| CWE-798 | 硬编码凭证 |
| CWE-79 | 跨站脚本（XSS） |
| CWE-78 | 操作系统命令注入 |
| CWE-502 | 不安全反序列化 |
| CWE-611 | XML 外部实体注入（XXE） |
| CWE-284 | 越权访问 / IDOR |
| CWE-327 | 弱加密算法 |
| CWE-601 | 开放重定向 |
| CWE-209 | 错误信息泄露 |
| CWE-117 | 日志注入 |

## 附录 B：主要命令速查

| 场景 | 命令 |
| :--- | :--- |
| 离线演示 | `python -m agent.cli --mode vuln --mock` |
| 单样本 | `python -m agent.cli --mode vuln --mock --sample SQLI-01` |
| 真实模型 20 样本 | `python -m agent.cli --mode vuln --dataset agent/vuln/data/owasp_java_benchmark_v2.json --max-retries 3` |
| 真实 Semgrep 复扫 | `python -m agent.cli --mode vuln --rescan-engine semgrep --mock --sample SQLI-01` |
| 自动 PoC 生成 | `python -m agent.cli --mode vuln --sample SQLI-01 --generate-poc` |
| SARIF 归一化 | `python -m agent.cli --mode vuln --sast-report reports/semgrep.sarif --project target-java-app` |
| Python 测试 | `python -m unittest discover -s tests -v` 或 `python -m pytest -q` |
| Python Mock 基准 | `python -m agent.cli --mode vuln --mock --project target-python-app` |
| Python 困难样本对比 | `python -m agent.vuln.m2_benchmark --project target-python-app --dataset agent/vuln/data/m3_hard_cases.json --mock-fixtures agent/vuln/fixtures/mock_hard_python --review-fixtures agent/vuln/fixtures/reviews_hard_python --hidden-tests agent/vuln/fixtures/hidden_tests_python --baseline-dir agent/vuln/fixtures/baseline_python --label python` |
