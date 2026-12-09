# Skill dependency rules

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

Data for dependency, artifact, and permission analysis: known-vulnerable coordinates, registry
policy, supply-chain evidence combinations, and finding profiles.

## Contents

| File | Purpose |
| --- | --- |
| `registry-policy.json` | Registry lookup policy: which registries, which statuses are acceptable, how to treat unknown packages |
| `verified.yaml` | Verified dependency records (exact version, hash, and the confirmation that justified trusting them) |
| `evidence_rules.json` | Archive evidence rules with `when` conditions, severity, confidence, category, and labels |
| `conditions.json` | Fact conditions for bytecode, registry, and encrypted-install analysis |
| `finding_profiles.json` | Category, impact, and labels for each dependency finding shape |

## Notes

- Archive rules can combine `fact`, `all`, `any`, and `not`. Multiple rules may be added;
  each must prove both a file-type mismatch and a dangerous executable member to support
  the current evidence output.
- Other supply-chain stages use named conditions in `conditions.json`. Conditions can only
  reference facts provided by that stage, and required evidence is checked on load.
- `verified.yaml` is an allowlist with proof; an entry without a hash or confirmation is
  rejected.
- Lookup failure is recorded as "unknown", never as "safe".
