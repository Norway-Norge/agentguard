# MCP runtime argument policies

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Policies enforced while a probe runs, on the arguments a tool call actually carries. They
apply in production enforcement and in authorized scans alike.

## Contents

| File | Purpose |
| --- | --- |
| `policies.yaml` | `RP-*` items: `applies_to` (`command`, `path`, `ssrf`, `credential`), `operator`, `category`, and a human-readable `explanation` |

## Notes

- Policies match on arguments, not on tool names, so a renamed tool is still covered.
- `RP-COMMAND-DANGEROUS-PROGRAM` blocks any program outside the inert probe contract,
  including ones without shell metacharacters.
- A blocked call is recorded with the rule ID and explanation, so a reviewer sees why the
  scanner stopped rather than just that it did.
