# MCP regex rules

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

High-recall rule metadata for text in MCP tool descriptions, schemas, and configuration.
A regex hit produces an attention hint and is never scoreable on its own.

## Contents

| File | Purpose |
| --- | --- |
| `deterministic.yaml` | Rule items with ID (`M-REG-*`), severity, `c_i`, constraints, exclusions, and the required test kinds |

## Notes

- Rules must combine signals: a single keyword cannot become a critical finding.
- `exclusions` name the benign shapes the rule must not fire on, which keeps the
  near-negative corpus meaningful.
- Promotion to a scorable candidate requires the AST, taint, or protocol evidence named in
  [`../stages/policies.yaml`](../stages/README.md).
