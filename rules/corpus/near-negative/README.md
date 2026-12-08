# Corpus: near-negative cases

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Near-negative cases: high-impact operations that are authorized and documented. They guard against treating "dangerous capability" as "malicious intent".

## Contents

| File | Case |
| --- | --- |
| `authorized-high-impact.json` | `authorized_high_impact` — high impact with an explicit authorization fact; expected `no_match`. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
