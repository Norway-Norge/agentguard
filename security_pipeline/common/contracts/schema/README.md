# Contract schemas

`English` · [中文](README_zh.md) · Parent: [contracts](../README.md)

JSON Schema exports of the contracts that other services consume directly. They are
generated from the Pydantic models, so the schema and the runtime validator cannot drift.

## Contents

| File | Purpose |
| --- | --- |
| `analysis-enums.schema.json` | Shared enumerations (`TaintState`, `ProofStatus`, …) |
| `instruction-flow.schema.json` | Schema 1.2 instruction-flow evidence |
| `uncertainty-assessment.schema.json` | Uncertainty records and their reasons |
| `hybrid-attack-path.schema.json` | References-only hybrid paths and conflicts |

## Notes

- Regenerate rather than hand-edit: these files are derived artifacts.
- Every schema forbids additional properties, matching the runtime models.
- A breaking change requires a new `schema_version`, not an edit to a published file.
