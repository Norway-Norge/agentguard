# MCP 动态模板

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

面向获授权动态测试的模板与规则元数据。每个模板都隔离运行、使用合成 canary、要求回滚，并对调用次数与实际耗时设上限。

## 内容

| 文件 | 用途 |
| --- | --- |
| `templates.yaml` | `mcp-side-effect-canary`、`mcp-result-canary`：威胁、oracle、`max_calls`、`timeout_seconds`、`isolated`、`rollback_required` |
| `rules.yaml` | 把观测映射为发现的动态规则条目 |
| `transcript.yaml` | 面向已捕获 MCP 会话的规则：投毒、诱导、隐藏与编码载荷 |

## 说明

- `max_calls: 3` 与 `timeout_seconds: 10` 是公布的默认值；扫描可下调，但单工具上限不得超过十次。
- 缺少 `isolated: true` 或 `rollback_required: true` 的模板在加载时被拒绝。
- 只有独立 oracle（返回数据或实测副作用）才能确认动态发现；目标自称成功不算。
