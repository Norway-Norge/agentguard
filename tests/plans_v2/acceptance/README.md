# Acceptance suites (M10)

`English` · [中文](README_zh.md) · Parent: [plans_v2](../README.md)

One file per milestone, asserting the acceptance criteria the plan promised: the plan
document exists, the registry status matches the implementation, the steps and module items
are actually exercised, and the outputs are decision-ready.

## Contents

| File | Focus |
| --- | --- |
| `test_m00_overview.py` | Every plan document exists with steps and acceptance criteria; the public contract catalog matches the registry |
| `test_m01_acceptance.py` | Three input modes produce one unified context |
| `test_m02_acceptance.py` | The evidence pipeline produces scoring-ready output |
| `test_m03_acceptance.py` | Static scan is isolated, records engine statistics, and survives one analyzer failure |
| `test_m04_acceptance.py` | Threshold boundaries, hard-block override, and identical output for identical input |
| `test_m05_acceptance.py` | Five engines run and generate a non-executing dynamic plan |
| `test_m06_acceptance.py` | Fail-closed authorization, deterministic cases, Oracle-only confirmation, drift |
| `test_m07_acceptance.py` | Fusion scores one root once, all eight MHB detectors are traceable |
| `test_m08_acceptance.py` | Rule directory is populated, configuration is signed, release gates hold |
| `test_m09_acceptance.py` | Route coverage, layer boundaries, and no engine depending on the API |
| `test_m10_acceptance.py` | Full M01–M10 run reaches a formal release with all quantitative targets |

## Notes

- These tests assert *honesty* as much as capability: an unimplemented module must say so.
- Acceptance failures name the missing evidence identifier, because that is what blocks the
  release.
- The suite is read-only over the pipeline: it never mutates a rule bundle or a database.
