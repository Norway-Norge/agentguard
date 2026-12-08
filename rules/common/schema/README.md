# Rule schemas

`English` · [中文](README_zh.md) · Parent: [common](../README.md)

JSON Schema documents used by editors, reviewers, and external rule authors. They describe
the allowed shape of a rule or a Plans-v2-Plus rule; they are not the runtime validator.

## Contents

| File | Purpose |
| --- | --- |
| `rule.schema.json` | Required fields, enums, and constraints for a standard rule document |
| `plus-rule.schema.json` | The extended shape for Plans-v2-Plus semantic rules and their test specs |

## Notes

- Runtime validation lives in `security_pipeline/governance/registry.py`; when the two
  disagree, the runtime rejects the document and the schema is corrected.
- Both schemas forbid additional properties, so an authoring tool cannot smuggle fields
  that the registry would silently drop.
