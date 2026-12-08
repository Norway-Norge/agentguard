# Corpus: evasion cases

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Evasion cases: the same malicious shape expressed through aliasing, Unicode confusables, or reflection. The verdict must stay `match`.

## Contents

| File | Case |
| --- | --- |
| `alias-unicode-reflection.json` | `alias_unicode_reflection` — three evasions in one case; expected `match`. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
