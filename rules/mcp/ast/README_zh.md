# MCP AST 规则

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

针对 MCP 源码的 AST 规则元数据：哪种可达性形态构成发现，例如已注册工具的处理函数参数抵达高影响 API 调用。

## 内容

| 文件 | 用途 |
| --- | --- |
| `reachable.yaml` | `M-AST-*` 条目：源（`tool_argument`）、汇（`high_impact_api`）、约束（`registered_tool_handler_is_reachable`）、排除（`fixed_bounded_operation`） |

## 说明

- 只有当处理函数从已注册工具可达时规则才触发，因此 AST 引擎依赖 M01 的对象/处理函数绑定，而不是单纯扫描文件。
- `fixed_bounded_operation` 是标准排除项：常量操作即使看起来危险也不受污点影响。
- 每条规则声明支持语言（`python`、`typescript`），不支持的语言会产生显式的“未分析”结果，而不是静默通过。
