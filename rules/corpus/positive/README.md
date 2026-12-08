# Corpus: positive cases

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Cases that must match. Each file states the expected verdict `match` plus the facts that justify it, so a regression in recall shows up as a failing rule test rather than as a silent score change.

## Contents

| File | Case |
| --- | --- |
| `abstract-attack-chain.json` | `abstract_attack_chain` — untrusted source, reachable sink, and impact, with no concrete target. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
