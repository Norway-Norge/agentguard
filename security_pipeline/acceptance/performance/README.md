# Quantitative acceptance metrics

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Adapters that turn the twelve mandatory quantitative targets into acceptance records. Eleven
come from M08's measured gates; the twelfth is the per-tool dynamic call budget.

## Contents

| File | Purpose |
| --- | --- |
| `metrics.py` | `assemble_metrics` — builds each metric from observations and checks its threshold |

## Notes

- A metric must carry automated evidence; a hand-entered value is rejected.
- A missing observation fails the metric: "not measured" can never pass a performance gate.
- The dynamic budget gate uses the same threshold the runtime enforces (per-tool calls at
  most ten), so the acceptance test and the runtime cannot drift apart.
