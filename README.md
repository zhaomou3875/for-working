# Java & Spring Boot Verify Agent — 面向 AI 生成单测的确定性验证闭环系统

本项目实现了一个 **Python 调度 + Java / Spring Boot / Maven 确定性沙箱验证** 的闭环系统，专门用来解决“如何保证 AI 生成的单元测试在编译、分层规范、语义断言和防作弊上真正可靠”的问题。

## 核心能力（原生支持 Spring Boot 3）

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
- `target-java-app/`：内置 **Spring Boot 3.3.5 + Java 17 + Validation + Mockito + MockMvc + JaCoCo 0.8.12** 靶场工程
  - 领域层：`OrderPricingService`、`RetryPolicyEvaluator`、`UserAccountManager`
  - Spring Boot 分层：`BillingApplication`、`OrderController`（`@RestController`）、`OrderApplicationService`（`@Service`）、`OrderRepository`（接口）、`CreateOrderRequest`/`OrderResponse`（DTO）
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
