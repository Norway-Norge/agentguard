# Skill static rules

`English` · [中文](README_zh.md) · Parent: [skill](../README.md)

Independent rule and configuration data for Skill static detection. The detectors load these
files as data; the traversal, summarization, and combination logic stays in
`security_pipeline/skill/detection/`.

## Contents

| Path | Contents |
| --- | --- |
| [`regex/`](regex/README.md) | Regex rule metadata and the runtime (`runtime.json`) pattern data |
| [`ast/`](ast/README.md) | AST reachability rules, the high-impact API list, call rules, and finding profiles |
| [`dependency/`](dependency/README.md) | Dependency rules, registry policy, supply-chain evidence rules, and finding profiles |
| [`taint/`](taint/README.md) | Sources, sinks, transforms, guards, sanitizers, declassifiers, summaries, risk matrix, and `runtime.json` |
| [`yara/`](yara/README.md) | YARA sources, metadata, and the compiled composite signatures in `runtime.json` |
| [`auxiliary/`](auxiliary/README.md) | Matching patterns and capability mappings used by AST, supply-chain, dependency, and helper analysis |

## Notes

- The bundle is validated by `security_pipeline.rules`: the governance registry recursively
  loads the YAML and compiles the YARA sources, while the runtime JSON is loaded and
  validated by the detectors.
- Newly created governed bundles include a file digest of the rule resources in their
  signature, and validation compares file contents.
- Runtime rules are read when the process starts; a change needs a restart. The governance
  signature currently offers no hot reload and no scan-time snapshot.
- AST traversal, the remaining supply-chain evidence combination, and special conditions are
  still implemented in `security_pipeline/skill/detection/`.
