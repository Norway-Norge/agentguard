# Skill AST rules

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

Data for syntax-level confirmation: which APIs matter, how a call is recognised, and what a
finding should look like once the AST engine confirms it.

## Contents

| File | Purpose |
| --- | --- |
| `apis.json` | High-impact API families: `command_execution`, `code_execution`, `deserialization`, `dynamic_import`, `network_requests`, … |
| `call_rules.json` | Call patterns and the conditions under which a matched call is a sink |
| `reachable.yaml` | Governed `S-AST-*` metadata: sources, sinks, constraints, exclusions, tests |
| `finding_profiles.json` | Category, impact text, labels, and severity for each AST finding shape |

## Notes

- `apis.json` is a list of qualified names, so `os.system` and a locally defined `system`
  cannot be confused.
- A call rule may require a condition (a constant argument, a specific keyword) — a matched
  name alone is not enough.
- Findings produced here carry a location and a source symbol, so a reviewer can see the
  enclosing function without re-reading the repository.
