# Contract suites

`English` · [中文](README_zh.md) · Parent: [plans_v2](../README.md)

Pins the public shapes and their invariants: what a contract must reject, what it must
preserve, and what it must never claim.

## Contents

| File | Invariants asserted |
| --- | --- |
| `test_m00_contracts.py` | A transform cannot remove a label; a treatment needs sink-specific proof; an unproven treatment cannot claim safety |
| `test_m01_contracts.py` | Local/remote input shapes, canonical relative paths, authorization scope and window, published JSON schemas |
| `test_m02_contracts.py` | Safe treatment requires precondition plus proof; raw parameter values are rejected; stable IDs are immutable |
| `test_m03_contracts.py` | Every engine output is an M02 finding; YARA never claims a taint flow |
| `test_m04_contracts.py` | The decision schema contains all public gate fields and no analyzer reliability coefficient |
| `test_m05_contracts.py` | Dynamic candidates are linked and non-executing; the scan result carries no scoring |
| `test_m06_contracts.py` | No gate fields in the public result; per-tool budget capped at ten; confirmation requires an independent oracle |
| `test_m07_contracts.py` | Score, gate, policy, monitoring, and trace are all present; exactly six scoring dimensions |
| `test_m08_contracts.py` | Rule identity, version, severity, confidence, and tests are required; contracts are V1.1 |
| `test_m09_contracts.py` | All six task states; remote work needs the dynamic queue; trace coverage is complete |
| `test_m10_contracts.py` | Twelve metrics plus M01–M09; automated evidence only; reproducibility pinned to commit and rule version |

## Notes

- Most of these tests assert something *cannot* be expressed. That is the point: the contract
  is the defence, not the caller's discipline.
- A failing contract test is a design discussion, not a test to relax.
