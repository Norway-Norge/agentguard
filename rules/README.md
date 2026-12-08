# Versioned M08 rule bundle

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

The YAML, JSON, and YARA documents in this directory are data inputs to
`governance.RuleRegistry`; they are not imported as Python modules and contain no
cyber-range-specific targets.

- `skill/static/regex/`, `skill/static/ast/`, `mcp/regex/`, `mcp/ast/`, and `mcp/protocol/`
  hold engine-specific strict rule metadata.
- Both `skill/static/taint/` and `mcp/taint/` contain the complete
  Source/Sink/Transform/Guard/Sanitizer/Declassifier/Summary family plus a versioned risk
  matrix.
- `skill/static/yara/` and `mcp/yara/` contain governed `.yar` sources with matching
  metadata; loading fails when either side is missing or malformed.
- `mcp/dynamic/` holds dynamic rule metadata and isolated Canary/rollback templates.
- `scoring/` holds V1.1 weights, thresholds, Hard Blocks, and context coefficients.
- `tests/corpus.yaml` locks positive, negative, near-negative, evasion, treatment, dynamic,
  and performance cases by digest.
- `calibration/calibration.yaml` binds every `c_i` to labeled data.
- `common/schema/rule.schema.json` is the external rule-authoring schema; Pydantic performs
  the authoritative runtime validation with unknown fields forbidden.

## Layout

| Path | Contents |
| --- | --- |
| [`skill/`](skill/README.md) | Skill rule families (static engines, semantic packs) |
| [`mcp/`](mcp/README.md) | MCP rule families (static engines, protocol, dynamic, runtime stages) |
| [`corpus/`](corpus/README.md) | Minimal labeled cases referenced by the governance corpus |
| [`scoring/`](scoring/README.md) | Versioned scoring configurations |
| [`calibration/`](calibration/README.md) | Rule-level confidence calibration data |
| [`common/`](common/README.md) | Shared schemas and intent projection |
| [`tests/`](tests/README.md) | Corpus digest locks and rule test matrices |

## Rules

- Rules are data, never code. Behaviour that cannot be expressed as data lives in
  `security_pipeline/`, not here.
- Every rule carries an ID, version, severity, and at least one test reference; duplicates
  are rejected at load time.
- Changing any file here changes the signed bundle digest, so it requires a release through
  `governance/release.py`.
