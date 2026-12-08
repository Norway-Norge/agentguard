# Corpus: performance manifests

`English` · [中文](README_zh.md) · Parent: [corpus](../README.md)

Repository-scale manifests used to assert timing budgets. They describe size and shape, not detections.

## Contents

| File | Case |
| --- | --- |
| `medium-repository-manifest.json` | `medium_repository_manifest` — file counts and entry shapes for the medium repository budget. |

## Notes

- The file digest is locked by `rules/tests/corpus.yaml`; editing the case means updating the lock and the bundle signature.
- Facts are abstract on purpose: the case must not become a fingerprint of one sample.
