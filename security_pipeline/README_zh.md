# Plans-v2 实现范围

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

本包只包含 `docs/superpowers/plans-v2/` 所定义的实现。

M00 实现在 `common/`；M01 实现在 `input_context/`；M02 实现在 `evidence/`；M03 实现在 `skill/detection/`；M04 实现在 `skill/risk_gate/`；M05 实现在 `mcp/frameworks/` 与 `mcp/source_detection/`；M06 实现在 `mcp/dynamic_detection/`；M07 实现在 `mcp/risk_gate/`；M08 实现在 `governance/` 与 `rules/`。M09 实现在 `platform/`；M10 实现在 `acceptance/` 及其 `tests/plans_v2/` 套件中。已完成的 M00-M10 目录不含仅占位的脚手架。目录存在并不等于实现声明。

| 模块 | 目录 | 状态 |
|---|---|---|
| M00 | `common/` | 基础完成 |
| M01 | `input_context/` | 实现完成 |
| M02 | `evidence/` | 实现完成 |
| M03 | `skill/detection/` | 实现完成 |
| M04 | `skill/risk_gate/` | 实现完成 |
| M05 | `mcp/frameworks/`、`mcp/source_detection/` | 实现完成 |
| M06 | `mcp/dynamic_detection/` | 实现完成 |
| M07 | `mcp/risk_gate/` | 实现完成 |
| M08 | `governance/`、`rules/` | 实现完成 |
| M09 | `platform/` | 实现完成 |
| M10 | `acceptance/` 与 `tests/plans_v2/` | 实现完成 |

## 子模块

| 路径 | 说明 |
| --- | --- |
| [`common/`](common/README_zh.md) | M00 架构注册表、术语与跨模块合约 |
| [`input_context/`](input_context/README_zh.md) | M01 输入解析与上下文建模 |
| [`evidence/`](evidence/README_zh.md) | M02 统一发现、证据图、聚类与融合 |
| [`skill/`](skill/README_zh.md) | M03/M04 以及 Skill 动态与语义检测 |
| [`mcp/`](mcp/README_zh.md) | M05/M06/M07 以及离线检测 |
| [`dynamic_runtime/`](dynamic_runtime/README_zh.md) | MCP 动态执行运行时 |
| [`governance/`](governance/README_zh.md) | M08 规则治理与发布 |
| [`platform/`](platform/README_zh.md) | M09 API、任务、存储、报告与 LLM 边界 |
| [`acceptance/`](acceptance/README_zh.md) | M10 验收与发布决策 |
| [`rules/`](rules/README_zh.md) | 外部受治理规则包的定位与校验 |
| [`supply_chain/`](supply_chain/README_zh.md) | Skill 与 MCP 共用的依赖增益 |
| [`intent/`](intent/README_zh.md) | 与门控解耦的意图分类 |
