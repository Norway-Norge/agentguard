# M08 rule governance

`English` · [中文](README_zh.md)

This package implements the M08 V1.1 governance boundary:

- `registry.py` loads strict engine-specific YAML metadata, validates matching YARA
  sources and corpus digests, rejects duplicate rule IDs and incomplete treatment
  semantics, locks rules/scoring/taint-matrix/corpus/calibration versions, and signs
  the resulting bundle.
- `workflow.py` provides the threat-chain development template and merge checks for
  compilation, unit tests, regression tests, negative cases, evasions, and treatment
  bypasses.
- `calibration.py` derives rule-level `c_i` from labeled precision or an explicit
  temporary family prior and compares historical replays.
- `metrics.py` computes all release thresholds from raw correctness, performance, and
  reproducibility observations.
- `release.py` enforces `draft -> shadow -> canary -> production`, retains the previous
  stable signed bundle, and permits rollback only when its locked result is reproducible.

The implementation deliberately has no analyzer reliability multiplier `a_i`. Detection
engines consume the signed `RuleBundle`; the governance flow does not import or execute
target content.
