# MCP dynamic templates

`English` · [中文](README_zh.md) · Parent: [mcp](../README.md)

Templates and rule metadata for authorized dynamic testing. Each template is isolated,
uses a synthetic canary, requires rollback, and caps both calls and wall-clock time.

## Contents

| File | Purpose |
| --- | --- |
| `templates.yaml` | `mcp-side-effect-canary`, `mcp-result-canary` — threat, oracle, `max_calls`, `timeout_seconds`, `isolated`, `rollback_required` |
| `rules.yaml` | Dynamic rule items that map observations to findings |
| `transcript.yaml` | Rules for captured MCP transcripts: poisoning, steering, concealment, encoded payloads |

## Notes

- `max_calls: 3` and `timeout_seconds: 10` are the published defaults; a scan may lower them
  but the per-tool cap can never exceed ten.
- A template without `isolated: true` and `rollback_required: true` is rejected at load
  time.
- Only an independent oracle (returned data or measured side effect) can confirm a dynamic
  finding; a target that merely claims success does not.
