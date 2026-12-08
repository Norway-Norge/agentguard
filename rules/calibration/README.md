# Rule calibration data

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

`calibration.yaml` binds every rule's confidence factor `c_i` to labelled observations, so a
confidence value can always be traced back to data rather than to an author's estimate.

## Contents

| File | Purpose |
| --- | --- |
| `calibration.yaml` | Per-rule `c_i` values, sample counts, data version, and the bound rule/corpus versions |

## Notes

- A rule without a calibration entry is rejected by the registry; there is no implicit
  default.
- `ci` may be derived from measured precision or from an explicit temporary family prior,
  but the prior must be marked as temporary and carries a review date.
- Calibration is versioned together with the rule bundle, so a report can state exactly
  which calibration produced its score.
