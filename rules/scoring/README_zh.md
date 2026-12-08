# 评分配置

`中文` · [English](README.md) · 上级：[rules](../README_zh.md)

Skill 与 MCP 风险门控使用的带版本评分参数：上下文系数、六维权重、缓解系数、阈值与硬阻断清单。

## 内容

| 文件 | 用途 |
| --- | --- |
| `skill_v2.yaml` | `skill_v2` v1.1.0：上下文系数（automatic 1.0 → unreachable 0.1）、聚类阈值 0.8、六维权重、缓解系数、`HB-01..06`、阈值 60/40/20 |
| `mcp_v1.yaml` | `mcp_v1` v1.1.0：MCP 上下文系数（dynamic_triggered、remote_direct、source_reachable）、MCP 缓解系数、`MHB-01..08`、阈值 60/40/20 |

## 说明

- 六维权重固定为 impact 0.30、exploitability 0.20、reachability 0.15、privilege/asset 0.10、evidence 0.15、autonomy/persistence 0.10；其他形态的配置会被拒绝。
- 不存在分析器可靠性系数；`llm_trust`（0.65）限定 LLM 结论对分数的影响幅度。
- 修改此处任何数值都会改变报告的 `scoring_version` 溯源，因此报告始终可在其生成时的数值下重读。
