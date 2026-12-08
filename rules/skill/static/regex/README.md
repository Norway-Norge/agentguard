# Skill regex data

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

The largest single rule family: high-recall, multi-signal regex rules for Skill text and
scripts. A rule fires only when every signal group matches, which keeps a lone keyword from
becoming a finding.

## Contents

| File | Purpose |
| --- | --- |
| `runtime.json` | Executable rule data: `rule_id` (`S-REG-*`), `category` (`S01`…), `severity`, `confidence`, and `signal_groups` of named patterns |
| `deterministic.yaml` | The governed metadata for the same rules: tests, exclusions, remediation, and version |

## Notes

- `signal_groups` is a conjunction: a rule with an unmatched group produces nothing, and the
  finding records which groups matched.
- Patterns are data, so a new rule is a JSON edit plus a version bump — not a code change.
- The parser in `security_pipeline/skill/detection/regex_engine.py` only interprets this
  data; it contains no target-specific pattern.
