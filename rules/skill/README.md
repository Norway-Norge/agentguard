# Skill rule families

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

Skill detection rules in two families: `static/` for the deterministic engines that read the
Skill's files, and `semantic/` for multilingual instruction analysis over the Skill text.

## Contents

| Path | Family | What it declares |
| --- | --- | --- |
| [`static/`](static/README.md) | Static engines | Regex, AST, dependency/supply-chain, taint, YARA, and auxiliary matching data |
| [`semantic/`](semantic/README.md) | Semantic | Ontology, language packs, and predicate-based hard-block policies |

## Notes

- Rules are data. The traversal, summarization, and combination logic stays in
  `security_pipeline/skill/detection/`.
- Both families are validated by the same registry, so a Skill rule and an MCP rule cannot
  collide on ID.
- Hard blocks `HB-01..06` are declared in [`../scoring/skill_v2.yaml`](../scoring/README.md);
  the semantic hard-block policy adds predicate-based rules on top but cannot renumber the
  static ones.
