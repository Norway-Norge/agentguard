# Cross-module integration checks

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Checks that no two modules make the same decision differently: architecture ownership,
report-versus-Gate agreement, and full evidence traceability.

## Contents

| File | Purpose |
| --- | --- |
| `checks.py` | `architecture_check`, `report_gate_check`, `traceability_check` |

## Notes

- `architecture_check` verifies the frozen module ownership from M00 and rejects an import
  that would let one module reimplement another's decision.
- `report_gate_check` compares the rendered report against the Gate decision; a mismatch
  blocks release rather than being reconciled at runtime.
- `traceability_check` requires every finding, score component, and hard block to resolve to
  a persisted evidence identifier.
