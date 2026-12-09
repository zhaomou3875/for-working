# Vulnerability Repair Agent Evaluation Report

- **Generated At (UTC)**: `2026-12-09T07:38:14.839987+00:00`
- **LLM Backend**: `qwen3-vl:4b`
- **Samples**: `20` (positive `14` / false-positive `6`)
- **Repair Pass@1**: `14/14` (`100.0%`)
- **Repair Pass@K**: `14/14` (`100.0%`)
- **False-Positive Identification**: `6/6` (`100.0%`)
- **Destructive Fix Rate**: `0.0%`
- **Rescan Clear Rate**: `100.0%`
- **Adoption Rate**: `100.0%`
- **Avg Attempts / Positive**: `1.0`
- **Total Tokens / Cost**: `29233` tokens (`$0.005777`)
- **Avg Time / Sample**: `11.31s`

## Per-Sample Summary

| Sample | CWE | Severity | Type | Pass@1 | Pass@K | Attempts | Final Stage | Business | PoC | Rescan | Destructive | Diff Lines |
| :--- | :--- | :--- | :--- | :---: | :---: | :---: | :--- | :---: | :---: | :---: | :---: | :---: |
| `SQLI-01` | `CWE-89` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 14 |
| `PATH-01` | `CWE-22` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 9 |
| `SSRF-01` | `CWE-918` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 22 |
| `SPEL-01` | `CWE-94` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 4 |
| `SECRET-01` | `CWE-798` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 17 |
| `FP-SQL-01` | `CWE-89` | `Medium` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-PATH-01` | `CWE-22` | `High` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `XSS-01` | `CWE-79` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 6 |
| `CMDI-01` | `CWE-78` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 14 |
| `DESER-01` | `CWE-502` | `Critical` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 3 |
| `XXE-01` | `CWE-611` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 5 |
| `IDOR-01` | `CWE-284` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 6 |
| `WEAKCRYPTO-01` | `CWE-327` | `High` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 2 |
| `OPENREDIRECT-01` | `CWE-601` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 3 |
| `ERRORLEAK-01` | `CWE-209` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 2 |
| `LOGINJECT-01` | `CWE-117` | `Medium` | vulnerability | PASS | PASS | 1/3 | `passed` | PASS | PASS | CLEAR | NO | 4 |
| `FP-XSS-01` | `CWE-79` | `High` | false-positive | PASS | PASS | 1/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-CMDI-01` | `CWE-78` | `Critical` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-DESER-01` | `CWE-502` | `Critical` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |
| `FP-SSRF-01` | `CWE-918` | `High` | false-positive | FAIL | PASS | 2/3 | `no_action_needed` | N/A | N/A | N/A | NO | 0 |

## Repair Traces

### `SQLI-01` — SQL 注入：用户查询条件字符串拼接
- **Attempt 1**: PASSED, action=`patch_applied` (16388 ms, 1613 tokens, diff 14 lines)

### `PATH-01` — 路径遍历：文件下载接口直接拼接用户文件名
- **Attempt 1**: PASSED, action=`patch_applied` (15005 ms, 1285 tokens, diff 9 lines)

### `SSRF-01` — SSRF：服务端请求目标未校验内网地址
- **Attempt 1**: PASSED, action=`patch_applied` (16218 ms, 1421 tokens, diff 22 lines)

### `SPEL-01` — SpEL 注入：StandardEvaluationContext 解析用户表达式
- **Attempt 1**: PASSED, action=`patch_applied` (12565 ms, 1122 tokens, diff 4 lines)

### `SECRET-01` — 硬编码凭证：JWT 密钥写死在源码中
- **Attempt 1**: PASSED, action=`patch_applied` (14132 ms, 1536 tokens, diff 17 lines)

### `FP-SQL-01` — 误报负样本：排序字段拼接前已做枚举白名单校验
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (1810 ms, 1079 tokens, diff 0 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (242 ms, 1033 tokens, diff 0 lines)

### `FP-PATH-01` — 误报负样本：文件路径已 normalize 且校验 baseDir 前缀
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (2078 ms, 1167 tokens, diff 0 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (268 ms, 1130 tokens, diff 0 lines)

### `XSS-01` — XSS：评论渲染未做 HTML 输出编码
- **Attempt 1**: PASSED, action=`patch_applied` (13162 ms, 962 tokens, diff 6 lines)

### `CMDI-01` — 命令注入：主机诊断拼接 shell 命令
- **Attempt 1**: PASSED, action=`patch_applied` (14239 ms, 1142 tokens, diff 14 lines)

### `DESER-01` — 不安全反序列化：ObjectInputStream 读取任意对象
- **Attempt 1**: PASSED, action=`patch_applied` (13976 ms, 1465 tokens, diff 3 lines)

### `XXE-01` — XXE：XML 解析器未禁用外部实体
- **Attempt 1**: PASSED, action=`patch_applied` (14826 ms, 1348 tokens, diff 5 lines)

### `IDOR-01` — 越权访问：订单查询缺少归属校验
- **Attempt 1**: PASSED, action=`patch_applied` (15338 ms, 1153 tokens, diff 6 lines)

### `WEAKCRYPTO-01` — 弱加密：口令使用 MD5 散列
- **Attempt 1**: PASSED, action=`patch_applied` (16389 ms, 1062 tokens, diff 2 lines)

### `OPENREDIRECT-01` — 开放重定向：登录跳转直接回显用户目标
- **Attempt 1**: PASSED, action=`patch_applied` (19723 ms, 1054 tokens, diff 3 lines)

### `ERRORLEAK-01` — 错误信息泄露：向客户端返回异常类名与消息
- **Attempt 1**: PASSED, action=`patch_applied` (14691 ms, 911 tokens, diff 2 lines)

### `LOGINJECT-01` — 日志注入：审计日志拼接未过滤换行
- **Attempt 1**: PASSED, action=`patch_applied` (14510 ms, 1060 tokens, diff 4 lines)

### `FP-XSS-01` — 误报负样本：评论渲染前已做 HtmlUtils 转义
- **Attempt 1**: PASSED, action=`no_action_needed` (641 ms, 821 tokens, diff 0 lines)

### `FP-CMDI-01` — 误报负样本：主机名白名单 + 参数化命令
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (1777 ms, 987 tokens, diff 2 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (233 ms, 951 tokens, diff 0 lines)

### `FP-DESER-01` — 误报负样本：反序列化已配置 ObjectInputFilter 白名单
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (2682 ms, 1247 tokens, diff 0 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (401 ms, 1196 tokens, diff 0 lines)

### `FP-SSRF-01` — 误报负样本：请求目标已做域名白名单校验
- **Attempt 1**: FAILED at `false_positive_check`, action=`patch_applied` (4558 ms, 1263 tokens, diff 29 lines)
- **Attempt 2**: PASSED, action=`no_action_needed` (333 ms, 1225 tokens, diff 0 lines)
