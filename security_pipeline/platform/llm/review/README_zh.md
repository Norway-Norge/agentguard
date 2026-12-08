# 检测审核

`中文` · [English](README.md) · 上级：[llm](../README_zh.md)

对已存在发现的受限语义审核：在有限的、仅含证据的上下文中，模型可以在公布区间内提升或降低置信度，但绝不可凭空造出发现。

## 内容

| 文件 | 用途 |
| --- | --- |
| `prompts.py` | 带版本、限定用途的审核提示词 |
| `mcp_prompts.py` | MCP 专用的受限审核提示词 |
| `schemas.py` | `LlmReviewVerdict`、`LlmReviewStatus`、`SupplyChainSemanticVerdict`、`SupplyChainIntentDeviation`、`SupplyChainReachability`、`ReviewRepositoryFile` |
| `service.py` | `DetectionReviewService`：有界调用、发现不可变、确定性兜底 |
| `supply_context.py` | 面向 Skill 供应链审核的有界、仅证据仓库视图 |
| `mcp_supply_context.py` | 面向 MCP 供应链审核的有界仓库视图 |

## 说明

- 发现不可变：审核产生附着于其上的注解，而不是替换它。
- 上下文构建器会脱敏并按时长预算截断，并记录截断了什么，使“部分完成”状态可解释。
- LLM 结论不能借用检测器的授权；部分完成或失败的审核上报为“部分”，而不是“同意”。
- 提示词禁止模型索取文件、工具或网络访问。
