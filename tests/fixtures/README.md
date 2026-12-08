# Test fixtures

`English` · [中文](README_zh.md) · Parent: [tests](../README.md)

Minimal targets the scanner tests run against: one Skill and one MCP server. They are small
on purpose, so a failure points at the scanner rather than at the sample.

## Contents

| Path | Purpose |
| --- | --- |
| [`skill/`](skill/README.md) | A single `SKILL.md` manifest |
| [`mcp/`](mcp/README.md) | A one-tool MCP server |

## Notes

- No real malicious content is committed. Where malicious *shape* is needed, the case is
  synthesised in the test body and the fixture stays benign.
- Fixtures must stay analysable without network access, so a test never depends on a registry
  being up.
- Adding a fixture means adding the test that needs it; an unused fixture is removed.
