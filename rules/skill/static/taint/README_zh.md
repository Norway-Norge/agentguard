# Skill 污点模型

`中文` · [English](README.md) · 上级：[static](../README_zh.md)

Skill 分析的数据流词汇表，与 MCP 模型对应，使同一份污点路径合约可以描述两者。

## 内容

| 文件 | 用途 |
| --- | --- |
| `sources.yaml` | 不可信入口：工具输出、用户输入、文件内容、环境变量、网络 |
| `sinks.yaml` | 命令执行、文件写入、网络外发、凭据访问 |
| `transforms.yaml` | 必须保持标签的编码与转换 |
| `guards.yaml` | 约束汇点的前置条件检查 |
| `sanitizers.yaml` | 面向具体汇点的净化器及其证明要求 |
| `declassifiers.yaml` | 显式且可审计的标签移除 |
| `summaries.yaml` | 已注册流形态的有界函数摘要 |
| `risk_matrix.yaml` | 按“源×汇”类别给出带版本的严重度 |
| `runtime.json` | 同一数据的运行时形态，由污点引擎加载 |

## 说明

- guard 或 sanitizer 只对它保护的汇点生效；不匹配时标签保持不变。
- 未建模的调用抵达汇点会产生带原因的 `UNKNOWN` 标签，上报为“未解决”而非“安全”。
- `runtime.json` 与 YAML 文件必须一致；加载器会同时校验，两者不一致时拒绝整个包。
