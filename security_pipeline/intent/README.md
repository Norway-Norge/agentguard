# Intent classification

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

Intent is classified once, here, and consumed by both Gates. The point of the separation is
that a risky configuration never becomes "malicious intent" by accident, and an attack chain
never becomes "benign" because the Gate wanted a low score.

## Contents

| File | Purpose |
| --- | --- |
| `service.py` | `IntentAssessmentService`, `IntentProjectionPolicy`, `load_intent_projection_policy`, `uncertainty_impact` |

## Notes

- Projection is deterministic and data-driven (`rules/common/intent-projection.yaml`); there
  is no model call in this path.
- Operational risk and author intent are separate axes: a vulnerable chain does not imply
  malice, and a complete attack chain does imply malicious intent.
- Decision-critical uncertainty produces `UNKNOWN` intent rather than a default; a Gate must
  treat `UNKNOWN` explicitly.
