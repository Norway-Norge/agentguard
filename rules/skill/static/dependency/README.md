# Skill dependency rules

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

Data for dependency, artifact, and permission analysis: known-vulnerable coordinates, registry
policy, supply-chain evidence combinations, and finding profiles.

## Contents

| File | Purpose |
| --- | --- |
| `registry-policy.json` | Registry lookup policy: which registries, which statuses are acceptable, how to treat unknown packages |
| `verified.yaml` | Verified dependency records (exact version, hash, and the confirmation that justified trusting them) |
| `evidence_rules.json` | `S-SUPPLY-*` rules with `required_evidence` conjunctions, severity, confidence, category, and labels |
| `finding_profiles.json` | Category, impact, and labels for each dependency finding shape |

## Notes

- A suspicious dependency is never a finding on its own: `required_evidence` lists the
  independent signals that must all be present (for example a file-type mismatch *and* a
  dangerous executable member).
- `verified.yaml` is an allowlist with proof; an entry without a hash or confirmation is
  rejected.
- Lookup failure is recorded as "unknown", never as "safe".
