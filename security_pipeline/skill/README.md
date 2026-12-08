# Skill modules

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

The Skill half of the pipeline. Detection produces evidence, the risk Gate turns evidence
into an installation decision, and dynamic validation confirms what static analysis could
only suspect.

## Contents

| Path | Module | Role |
| --- | --- | --- |
| [`detection/`](detection/README.md) | M03 | Static multi-engine detection; hands findings to M02 |
| [`risk_gate/`](risk_gate/README.md) | M04 | Scoring, hard blocks, and the installation recommendation |
| [`dynamic_detection/`](dynamic_detection/README.md) | Dynamic | Authorization-gated execution and LLM-review evidence |
| [`semantic_detection/`](semantic_detection/README.md) | Semantic | Multilingual instruction-intent analysis |

## Notes

- The four modules share one taint-path contract and one `Finding` contract, so their
  outputs fuse without translation.
- Only `risk_gate/` may produce an installation decision; detectors never do.
- Dynamic and semantic modules may raise confidence or add evidence, but neither can override
  a hard block.
