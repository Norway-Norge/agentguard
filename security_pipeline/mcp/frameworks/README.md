# MCP framework adapters

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Deterministic adapters that recover MCP registrations from source in several languages and
frameworks. They answer "which object is a tool, which function handles it, and what schema
does it declare" without importing or executing the target.

## Contents

| File | Purpose |
| --- | --- |
| `adapters.py` | `McpFrameworkAdapter` — Python (FastMCP and decorator styles), TypeScript, Go, and wrapper registries |

## Notes

- An adapter normalizes into the shared `McpSourceUnit` / `McpObjectBinding` models, so the
  engines downstream never branch on language.
- An unrecognised registration is reported as unresolved rather than ignored; a silently
  skipped server would look clean.
- Literal descriptions and schemas are preserved exactly, because later semantic review and
  metadata-drift comparison depend on the original text.
