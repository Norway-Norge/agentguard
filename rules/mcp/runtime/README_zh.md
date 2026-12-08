# MCP 运行时参数策略

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

在探针运行期间针对工具调用实际携带的参数执行策略。生产环境执法与授权扫描同样适用。

## 内容

| 文件 | 用途 |
| --- | --- |
| `policies.yaml` | `RP-*` 条目：`applies_to`（`command`、`path`、`ssrf`、`credential`）、`operator`、`category` 与可读的 `explanation` |

## 说明

- 策略匹配参数而非工具名，因此改名后的工具依然受控。
- `RP-COMMAND-DANGEROUS-PROGRAM` 阻断惰性探针合约之外的任何程序，包括不含 shell 元字符的情形。
- 被阻断的调用会连同规则 ID 与解释一起记录，评审者看到的是“为何被停止”，而不只是“被停止”。
