# 处置建议

`中文` · [English](README.md) · 上级：[llm](../README_zh.md)

面向已有结论用户的决策后建议：说明针对该发现该做什么，并以少量类型化动作表达，而不是自由文本。

## 内容

| 文件 | 用途 |
| --- | --- |
| `prompts.py` | 带版本的决策后建议提示词 |
| `schemas.py` | `LlmResolutionAdvice`、`RecommendedAction`、`AdviceActionType`、`LlmAdviceStatus` |
| `service.py` | `ResolutionAdviceService`：用途隔离、动作过滤与兜底 |

## 说明

- 建议只在结论产生之后生成，绝不影响该结论。
- 动作是白名单类型：模型无法编造可执行步骤，其返回内容也不会被执行。
- 建议调用失败时报告保持完整，并带上明确的“建议不可用”状态。
