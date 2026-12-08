# 前端组件

`中文` · [English](README.md) · 上级：[src](../README_zh.md)

展示型组件。每个组件通过 props 接收报告数据并渲染；没有任何组件自行判定结论或调用检测器。

## 内容

| 组件 | 渲染内容 |
| --- | --- |
| `ScanInputPanel.vue` | 输入方式选择、文件/链接表单、目标摘要与提交 |
| `DetectionProcess.vue` | M01–M09 流水线进度、参与引擎、耗时与跳过原因 |
| `RiskOverview.vue` | 风险评分、级别、建议与门控结论 |
| `RiskFunctionPanel.vue` | 由发现聚合出的风险函数名 |
| `FindingList.vue` | 发现的严重度、引擎、位置、置信度与可达性 |
| `TaintTrace.vue` | `TaintPathContract` Source → Transform/Guard/Sanitizer → Sink |
| `HybridAttackTrace.vue` | 跨证据的混合路径及其冲突 |
| `InstructionFlowGraph.vue` | 自然语言指令流（Schema 1.2） |
| `UncertaintyPanel.vue` | 显式不确定性及其原因 |
| `LlmReviewStatus.vue` | LLM 审核状态、结论与部分/失败说明 |
| `ResolutionAdvice.vue` | 决策后的类型化修复动作 |
| `McpRepositoryPanel.vue` | 仓库级 MCP 发现与绑定归属 |
| `DynamicCandidatePanel.vue` | MCP 动态候选与执行计划（不执行） |
| `SkillDynamicCandidatePanel.vue` | Skill 动态验证证据、因果与结论 |
| `BatchScanResults.vue` | 多文件 Skill 批量结果与逐项隔离 |
| `AssetEvaluationPanel.vue` | 资产级基准评测与真值对比 |

## 说明

- 组件从不自行推导结论：未知或不完整的取值显示为未知，而不会被四舍五入成令人安心的结果。
- 每个渲染出的发现都保留证据标识，读者可对照 API 响应核验。
- 大型面板有界，并显式分页或截断，而不是悄悄丢弃数据行。
