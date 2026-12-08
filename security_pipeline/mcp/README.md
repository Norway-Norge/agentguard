# MCP modules

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

The MCP half of the pipeline plus the offline detector that works without any runtime: static
source analysis, authorization-gated dynamic detection, risk aggregation, and the config /
transcript scanner.

## Contents

| Path | Module | Role |
| --- | --- | --- |
| [`frameworks/`](frameworks/README.md) | M05 support | Registration adapters for Python, TypeScript, Go, and wrappers |
| [`source_detection/`](source_detection/README.md) | M05 | Static source detection and dynamic-candidate planning |
| [`dynamic_detection/`](dynamic_detection/README.md) | M06 | Authorized remote execution and Oracle adjudication |
| [`risk_gate/`](risk_gate/README.md) | M07 | MCP scoring, connection Gate, and monitoring policy |
| `offline_detection.py` | Offline | Deterministic detection for MCP configs and captured transcripts |

## Notes

- `offline_detection.py` is the only module here that runs without a source tree: it analyses
  configuration files and recorded sessions, and never contacts a server.
- Static source detection produces `execute=false` candidates; only M06 may execute.
- All four sub-modules report through the M02 `Finding` contract, so MCP and Skill evidence
  share one graph.
