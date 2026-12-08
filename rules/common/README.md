# Shared rule data

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

Data shared by the Skill and MCP rule families: the JSON schema every rule document must
satisfy, and the intent-projection policy used to map evidence to intent categories.

## Contents

| Path | Purpose |
| --- | --- |
| [`schema/`](schema/README.md) | `rule.schema.json` and `plus-rule.schema.json` |
| `intent-projection.yaml` | Deterministic mapping from evidence shapes to intent classifications |

## Notes

- The schema files are the authoring contract; runtime validation is stricter than the
  schema because Pydantic forbids unknown fields.
- Intent projection is data-driven so that intent classification stays independent of the
  Gate policy that consumes it.
