# 安全要点分析

`中文` · [English](README.md) · 上级：[llm](../README_zh.md)

面向阅读者的只读综合层：把扫描器自有证据整理成简短、结构化的安全要点。它属于呈现，而非检测。

## 内容

| 文件 | 用途 |
| --- | --- |
| `prompts.py` | 用于结构化中文安全要点摘要的带版本提示词 |
| `schemas.py` | `SecurityKeyPointsAnalysis`、`SecurityAnalysisElement`、`SecurityAnalysisStatus` |
| `service.py` | `SecurityKeyPointsAnalysisService`：基于证据的有界只读综合 |

## 说明

- 每个要点都必须引用其来源发现或证据标识；无引用的主张会被 Schema 拒绝。
- 本服务从不回写报告或门控结论。
- 按合约输出中文；Schema 固定各节名称，使前端可以稳定渲染。
