# 核心工具

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

各检测层共用的运行时工具：基于内容派生的稳定标识符和敏感值脱敏。本包不含检测逻辑，导入时不执行 I/O，也不含任何针对特定目标的常量。

## 内容

| 文件 | 用途 |
| --- | --- |
| `ids.py` | `canonical_sha256` 对结构化数据做稳定哈希，`stable_id` 生成确定性标识符，`new_sortable_id` 生成可按时间排序的 ID |
| `redaction.py` | `redact_mapping`、`redact_for_logging`、`redact_secret_text`、`redact_secret_payload`、`contains_plaintext_secret`，服务于日志、报告与提示词边界 |

## 约定

- 标识符只由内容派生，不使用绝对路径、时间戳或进程状态，因此同一输入在任意机器上都得到相同 ID。
- 脱敏删除取值但保留引用（授权 ID、密钥名称），审计记录仍然可用。
- 这里的函数不得因畸形输入抛错；调用方把脱敏视为不可失败开放的边界。
