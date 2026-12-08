# MCP AST rules

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

AST rule metadata for MCP source: which reachability shape counts as a finding, for example
a registered tool handler whose argument reaches a high-impact API call.

## Contents

| File | Purpose |
| --- | --- |
| `reachable.yaml` | `M-AST-*` items: sources (`tool_argument`), sinks (`high_impact_api`), constraints (`registered_tool_handler_is_reachable`), exclusions (`fixed_bounded_operation`) |

## Notes

- A rule only fires when the handler is reachable from a registered tool, which is why the
  AST engine depends on M01's object/handler binding rather than on file scanning alone.
- `fixed_bounded_operation` is the standard exclusion: a constant operation is not tainted
  even when it looks powerful.
- Languages are declared per rule (`python`, `typescript`) so an unsupported language yields
  an explicit "not analysed" result instead of a silent pass.
