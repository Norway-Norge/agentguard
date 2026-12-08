# 跨模块合约

`中文` · [English](README.md) · 上级：[common](../README_zh.md)

在模块之间流转的数据结构：架构规格、污点路径、指令流、意图与不确定性评估，以及混合攻击路径。每个合约都由 M00 冻结并带版本。

## 内容

| 文件 | 用途 |
| --- | --- |
| `architecture.py` | `ModuleSpec`、`DataContractSpec`、`CapabilityOwnership`、`PipelineSpec`、`MilestoneSpec`、`TraceContext` |
| `taint.py` | `TaintPathContract`、`TaintStep`、`TaintEndpoint`、`aggregate_label_state`：Skill 与 MCP 共用一份路径合约 |
| `instruction_flow.py` | Schema 1.2 自然语言指令证据：`InstructionNode`、`InstructionEdge`、`InstructionFlowContract` |
| `intent.py` | `IntentAssessment`、`AnalysisCoverage`：意图与门控保持独立 |
| `uncertainty.py` | `UncertaintyAssessment`、`UncertaintyReason`：不确定性是证据，而非隐式的“安全” |
| `hybrid_attack_path.py` | `HybridAttackPathContract`、`EvidenceConflict`：跨证据类型的仅引用式互证 |
| [`schema/`](schema/README_zh.md) | 跨越公共边界的合约的 JSON Schema 导出 |

## 说明

- 变换绝不能移除标签；只有带证明的、面向具体汇点的 sanitizer 才能清除。该规则编码在合约里，而不是由每个消费方各自实现。
- 这些合约继承 `ContractModel`，因此未知字段是被丢弃而不是被拒绝（`extra="ignore"`）。严格的 `extra="forbid"` 模型出现在 M09 平台、治理与 LLM Schema 中，而不在这里。
- `TraceContext` 是跨模块关联记录的唯一方式；任何模块都不得自造关联 ID。
