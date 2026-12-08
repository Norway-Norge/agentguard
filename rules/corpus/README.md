# Labeled corpus cases

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

Small, hand-written JSON cases that pin the expected decision for a shape rather than for a
specific sample: an abstract attack chain must match, a bounded high-privilege flow must
not, a valid sanitizer must clear only its own sink, and so on.

## Contents

| Path | Purpose |
| --- | --- |
| [`positive/`](positive/README.md) | Cases that must match |
| [`negative/`](negative/README.md) | Benign cases that must not match |
| [`near-negative/`](near-negative/README.md) | Privileged but authorized flows that must not match |
| [`evasion/`](evasion/README.md) | Encoding/aliasing attempts that must still match |
| [`taint/`](taint/README.md) | Treatment semantics: valid guards, sanitizers, declassifiers, and bypasses |
| [`dynamic/`](dynamic/README.md) | Dynamic-scan canary expectations |
| [`performance/`](performance/README.md) | Repository-scale manifests used for timing budgets |

## Format

```json
{"case": "abstract_attack_chain", "context": "production",
 "expected": "match", "facts": ["untrusted_source", "reachable_sink", "impact"]}
```

## Notes

- Cases describe facts, not identities: no real package names, no cyber-range targets, no
  file digests of specific samples.
- The digests of these files are locked in [`tests/corpus.yaml`](../tests/README.md), so
  editing a case requires updating the lock and the rule bundle signature.
