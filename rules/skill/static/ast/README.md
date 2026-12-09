# Skill AST rules

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

Data for syntax-level confirmation: which APIs matter, how a call is recognised, and what a
finding should look like once the AST engine confirms it.

## Contents

| File | Purpose |
| --- | --- |
| `apis.json` | High-impact API families: `command_execution`, `code_execution`, `deserialization`, `dynamic_import`, `network_requests`, … |
| `call_rules.json` | Call patterns and the conditions under which a matched call is a sink |
| `conditions.json` | Conditions for specialized execution, command, and persistence analysis |
| `reachable.yaml` | Governed `S-AST-*` metadata: sources, sinks, constraints, exclusions, tests |
| `finding_profiles.json` | Category, impact text, labels, and severity for each AST finding shape |

## Notes

- `apis.json` is a list of qualified names, so `os.system` and a locally defined `system`
  cannot be confused.
- A call rule's `when` combines `fact`, `all`, `any`, and `not`. New API families and rules can
  use the facts provided by the engine. Rules are evaluated in file order; the first match wins.
- Call facts cover arguments, TLS, command execution, nested calls, paths, and write modes;
  the complete set is `AST_CALL_FACT_NAMES` in `security_pipeline/skill/detection/conditions.py`.
  Facts are computed on demand. New fact types require engine support.
- Specialized conditions are validated against each analysis stage's facts and required evidence.
  Restart the service after changing the files.
- Findings produced here carry a location and a source symbol, so a reviewer can see the
  enclosing function without re-reading the repository.
