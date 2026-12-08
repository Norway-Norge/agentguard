# 报告

`中文` · [English](README.md) · 上级：[platform](../README_zh.md)

生成唯一一份规范 `ScanReport`，并渲染为 JSON、SARIF 或 Markdown。由于所有格式都来自同一实例，风险结论在不同视图之间不可能不一致。

## 内容

| 文件 | 用途 |
| --- | --- |
| `reporters.py` | `ReportGenerator`（组装规范报告）、`ReportRenderer`（JSON / SARIF / Markdown） |
| [`schema/`](schema/README_zh.md) | 规范报告对外发布的 JSON Schema |

## 说明

- 报告只由已持久化的合约组装；渲染器从不重新计算评分或门控结论。
- 每种格式都携带相同的发现标识与证据标识，因此 SARIF 消费方与 Markdown 读者看到的是同一批对象。
- 未知污点渲染为“明确未解决”，绝不是“安全”。
- 硬阻断一定指出它所依据的已持久化发现或调用。
