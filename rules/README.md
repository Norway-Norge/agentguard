# Versioned M08 rule bundle

The YAML and YARA documents in this directory are data inputs to
`governance.RuleRegistry`; they are not imported as Python modules and contain no
cyber-range-specific targets.

- `skill/static/regex/`, `skill/static/ast/`, `mcp/regex/`, `mcp/ast/`, and `mcp/protocol/`
  hold engine-specific strict rule metadata.
- Both `skill/static/taint/` and `mcp/taint/` contain the complete
  Source/Sink/Transform/Guard/Sanitizer/Declassifier/Summary family plus a
  versioned risk matrix.
- `skill/static/yara/` and `mcp/yara/` contain governed `.yar` sources with matching
  metadata; loading fails when either side is missing or malformed.
- `mcp/dynamic/` holds dynamic rule metadata and isolated Canary/rollback
  templates.
- `scoring/` holds V1.1 weights, thresholds, Hard Blocks, and context coefficients.
- `tests/corpus.yaml` locks positive, negative, near-negative, evasion, treatment,
  dynamic, and performance cases by digest.
- `calibration/calibration.yaml` binds every `c_i` to labeled data.
- `common/schema/rule.schema.json` is the external rule-authoring schema; Pydantic
  performs the authoritative runtime validation with unknown fields forbidden.
