# MCP protocol rules

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Contract checks over how an MCP server speaks: transport declaration, authentication
posture, tool input schema strictness, and annotation consistency with actual behaviour.

## Contents

| File | Purpose |
| --- | --- |
| `contract.yaml` | Protocol rule items with severity, evidence origin (transport/auth/schema/annotation), and required controls |

## Notes

- A "read-only" annotation that contradicts observable behaviour is a finding in its own
  right; the rule records both the claim and the contradiction.
- Endpoint and shell-substitution checks are constrained to security-relevant protocol
  fields, so an ordinary OAuth URL or an unrelated shell snippet in documentation does not
  fire.
- Transport evidence levels are explicit: declared, inferred, or proven. Only proven
  transport may drive a remote dynamic test.
