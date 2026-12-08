# Scoring configurations

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

Versioned scoring parameters consumed by the Skill and MCP risk Gates: context coefficients,
six-dimension weights, mitigation coefficients, thresholds, and the Hard Block list.

## Contents

| File | Purpose |
| --- | --- |
| `skill_v2.yaml` | `skill_v2` v1.1.0: context coefficients (automatic 1.0 → unreachable 0.1), clustering threshold 0.8, six-dimension weights, mitigation coefficients, `HB-01..06`, thresholds 60/40/20 |
| `mcp_v1.yaml` | `mcp_v1` v1.1.0: context coefficients for MCP (dynamic-triggered, remote-direct, source-reachable), MCP mitigation coefficients, `MHB-01..08`, thresholds 60/40/20 |

## Notes

- The six weights are fixed at impact 0.30, exploitability 0.20, reachability 0.15,
  privilege/asset 0.10, evidence 0.15, autonomy/persistence 0.10; a config with any other
  shape is rejected.
- There is no analyzer reliability coefficient; `llm_trust` (0.65) bounds how much an LLM
  verdict may move a score.
- Changing any value here changes the report's `scoring_version` provenance, so a report can
  always be re-read under the numbers that produced it.
