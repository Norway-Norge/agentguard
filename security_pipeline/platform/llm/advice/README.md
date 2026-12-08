# Resolution advice

`English` · [中文](README_zh.md) · Parent: [llm](../README.md)

Post-decision advice for a user who already has a verdict: what to do about this finding,
expressed as a small set of typed actions rather than free text.

## Contents

| File | Purpose |
| --- | --- |
| `prompts.py` | The versioned post-decision advice prompt |
| `schemas.py` | `LlmResolutionAdvice`, `RecommendedAction`, `AdviceActionType`, `LlmAdviceStatus` |
| `service.py` | `ResolutionAdviceService` — purpose isolation, action filtering, and fallback |

## Notes

- Advice is generated only after a decision exists; it can never influence that decision.
- Actions are an allowlist of types. The model cannot invent an executable step, and nothing
  it returns is executed.
- A failed advice call leaves the report intact with an explicit "advice unavailable" status.
