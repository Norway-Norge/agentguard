# Detection review

`English` · [中文](README_zh.md) · Parent: [llm](../README.md)

Constrained semantic review of findings that already exist: given bounded, evidence-only
context, the model may raise or lower confidence within a published range, and may never
invent a finding.

## Contents

| File | Purpose |
| --- | --- |
| `prompts.py` | Versioned, purpose-limited review prompt |
| `mcp_prompts.py` | MCP-specific constrained review prompt |
| `schemas.py` | `LlmReviewVerdict`, `LlmReviewStatus`, `SupplyChainSemanticVerdict`, `SupplyChainIntentDeviation`, `SupplyChainReachability`, `ReviewRepositoryFile` |
| `service.py` | `DetectionReviewService` — bounded calls, immutable findings, deterministic fallback |
| `supply_context.py` | Bounded, evidence-only repository view for Skill supply-chain review |
| `mcp_supply_context.py` | Bounded repository view for MCP supply-chain review |

## Notes

- Findings are immutable: review produces annotations attached to them, never a replacement.
- The context builder redacts secrets and truncates by budget, and records what it truncated
  so a "partial" status is explainable.
- An LLM verdict cannot borrow a detector's authority; a partial or failed review is reported
  as partial, not as agreement.
- The prompt forbids the model from requesting files, tools, or network access.
