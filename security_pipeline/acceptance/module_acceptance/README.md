# Module and milestone acceptance

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Aggregates M01–M09 evidence into the frozen milestone order. A milestone passes only when
every module it contains passes; a module passes only when its acceptance items carry
automated evidence.

## Contents

| File | Purpose |
| --- | --- |
| `checks.py` | `assemble_milestones` over the frozen M00 dependency order |

## Notes

- Ordering comes from the M00 registry, not from this file, so a new module cannot silently
  be inserted into a passing milestone.
- Missing evidence is a failure, not a warning: the aggregator distinguishes "not run" from
  "passed".
- The result keeps per-item granularity so a failing acceptance test names the item it broke.
