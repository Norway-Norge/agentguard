# LLM 边界

`中文` · [English](README.md) · 上级：[platform](../README_zh.md)

产品中唯一与语言模型交互的地方。一个无工具的 JSON 提供方、一个脱敏边界，以及三个用途隔离的消费方：检测审核、处置建议与安全要点分析。

## 内容

| 文件 | 用途 |
| --- | --- |
| `base.py` | `LlmProvider`、`HttpJsonLlmProvider`、`LlmPurpose`、`classify_llm_error`：最小化的无工具 JSON 传输 |
| `redaction.py` | 面向数据外发边界的脱敏别名 |
| [`review/`](review/README_zh.md) | 检测审核：有界、仅基于证据的结论 |
| [`advice/`](advice/README_zh.md) | 决策之后的修复建议 |
| [`security_analysis/`](security_analysis/README_zh.md) | 结构化的安全要点摘要 |

## 约定

- 提示词是带版本的文件，而不是服务代码中的字符串拼接。
- 模型只能对它收到的证据作注解，不能创建发现、改变评分或解除硬阻断。
- 每次调用在规模、时间与重试上都有界；失败一律退化为确定性兜底，而不是“空即成功”。
- 模型输出属于不可信输入：必须解析进严格 Schema，出现未知字段即拒绝。
