# Corpus: dynamic canary

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Dynamic-scan expectations: what a synthetic canary must observe when a target actually reaches a sink.

## Contents

| File | Case |
| --- | --- |
| `synthetic-canary.json` | `synthetic_canary` — the canary value must appear at the controlled sink. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
