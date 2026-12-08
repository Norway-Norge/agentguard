# Corpus: negative cases

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Benign cases that must not match: privileged actions that are bounded by authentication, an allowlist, explicit user confirmation, or isolation.

## Contents

| File | Case |
| --- | --- |
| `bounded-high-privilege.json` | `bounded_high_privilege` — high privilege plus four named bounds; expected `no_match`. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
