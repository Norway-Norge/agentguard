# Cross-module contracts

`English` · [中文](README_zh.md) · Parent: [common](../README.md)

The shapes that travel between modules: architecture specs, taint paths, instruction flows,
intent and uncertainty assessments, and hybrid attack paths. Every contract is frozen by
M00 and versioned.

## Contents

| File | Purpose |
| --- | --- |
| `architecture.py` | `ModuleSpec`, `DataContractSpec`, `CapabilityOwnership`, `PipelineSpec`, `MilestoneSpec`, `TraceContext` |
| `taint.py` | `TaintPathContract`, `TaintStep`, `TaintEndpoint`, `aggregate_label_state` — one path contract for Skill and MCP |
| `instruction_flow.py` | Schema 1.2 natural-language instruction evidence: `InstructionNode`, `InstructionEdge`, `InstructionFlowContract` |
| `intent.py` | `IntentAssessment`, `AnalysisCoverage` — intent kept independent from the Gate |
| `uncertainty.py` | `UncertaintyAssessment`, `UncertaintyReason` — uncertainty is evidence, never an implicit safe result |
| `hybrid_attack_path.py` | `HybridAttackPathContract`, `EvidenceConflict` — references-only corroboration across evidence kinds |
| [`schema/`](schema/README.md) | JSON Schema exports for the contracts that cross a public boundary |

## Notes

- A transform may never remove a label; only a sink-specific sanitizer with proof may clear
  one. That rule is encoded in the contract, not in each consumer.
- These contracts inherit `ContractModel`, so unknown fields are dropped rather than
  rejected (`extra="ignore"`). Strict `extra="forbid"` models exist in the M09 platform,
  governance, and LLM schemas rather than here.
- `TraceContext` is the only allowed way to correlate records across modules; no module may
  invent its own correlation ID.
