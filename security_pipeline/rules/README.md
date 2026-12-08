# Governed rule bundle access

`English` · [中文](README_zh.md) · Parent: [security_pipeline](../README.md)

The code that locates, validates, and stages the external rule data under `rules/`. It turns
a directory of YAML/JSON/YARA into a signed, versioned bundle that detectors may load.

## Contents

| File | Purpose |
| --- | --- |
| `__init__.py` | `validate_rule_bundle` — completeness, schema, and signature checks over the external bundle |
| `staged.py` | `DetectionStage`, `RuleAuthority`, `StagedRulePolicy`, `StagedRuleRegistry`, `built_in_staged_registry`; generic rule text validation |

## Notes

- The bundle lives outside the package (`rules/` at the repository root) and is loaded by
  path, so a deployment can mount a different governed bundle.
- Stage and authority metadata is data-driven; adding a stage is a policy change, not a new
  branch in the detectors.
- Validation fails closed: a missing file, an unknown field, or a mismatched YARA source
  rejects the whole bundle instead of loading the valid subset.
