# MCP 正则规则

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

面向 MCP 工具描述、Schema 与配置文本的高召回规则元数据。正则命中只产生注意力提示，本身永远不可评分。

## 内容

| 文件 | 用途 |
| --- | --- |
| `deterministic.yaml` | 规则条目：ID（`M-REG-*`）、严重度、`c_i`、约束、排除项与必需的测试类型 |

## 说明

- 规则必须组合多个信号：单个关键词不能成为严重发现。
- `exclusions` 明确列出不得触发的良性形态，这使得近反例语料具有实际意义。
- 升格为可评分候选需要 [`../stages/policies.yaml`](../stages/README_zh.md) 中指定的 AST、污点或协议证据。
