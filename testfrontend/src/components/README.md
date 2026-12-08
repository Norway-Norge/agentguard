# Frontend components

`English` · [中文](README_zh.md) · Parent: [src](../README.md)

Presentation components. Each one receives report data as props and renders it; none of them
decides a verdict or calls a detector.

## Contents

| Component | Renders |
| --- | --- |
| `ScanInputPanel.vue` | Input mode selection, file/link form, target hash, and submission |
| `DetectionProcess.vue` | M01–M09 pipeline progress, engines involved, timing, and skip reasons |
| `RiskOverview.vue` | Risk score, level, recommendation, and Gate conclusion |
| `RiskFunctionPanel.vue` | Risk function names aggregated from findings |
| `FindingList.vue` | Findings with severity, engine, location, confidence, and reachability |
| `TaintTrace.vue` | `TaintPathContract` Source → Transform/Guard/Sanitizer → Sink |
| `HybridAttackTrace.vue` | Cross-evidence hybrid path with conflicts |
| `InstructionFlowGraph.vue` | Natural-language instruction flow (Schema 1.2) |
| `UncertaintyPanel.vue` | Explicit uncertainty and its reasons |
| `LlmReviewStatus.vue` | LLM review status, verdicts, and partial/failed explanations |
| `ResolutionAdvice.vue` | Post-decision typed remediation actions |
| `McpRepositoryPanel.vue` | Repository-level MCP discovery and binding ownership |
| `DynamicCandidatePanel.vue` | MCP dynamic candidates and execution plans (non-executing) |
| `SkillDynamicCandidatePanel.vue` | Skill dynamic validation evidence, causality, and verdicts |
| `BatchScanResults.vue` | Multi-file Skill batch results and per-item isolation |
| `AssetEvaluationPanel.vue` | Asset-level benchmark evaluation against ground truth |

## Notes

- Components never derive a conclusion: an unknown or partial value is shown as unknown, not
  rounded to a reassuring one.
- Every rendered finding keeps its evidence identifier visible, so a reader can cross-check it
  against the API response.
- Large panels are bounded and paginate or truncate explicitly rather than dropping rows
  silently.
