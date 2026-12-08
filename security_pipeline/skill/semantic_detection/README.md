# Semantic detection

`English` · [中文](README_zh.md) · Parent: [skill](../README.md)

Multilingual instruction-intent analysis. It segments Skill text, classifies context
(execution, negation, quotation, defence), builds typed relations between entities from the
ontology, and emits flows and findings — deterministically, with no model call.

## Contents

| File | Purpose |
| --- | --- |
| `segmentation.py` | Markdown segmentation with exact raw offsets, so evidence maps back to the source bytes |
| `context.py` | `classify_context`, `split_clauses` — execution, negation, quotation, and defensive context |
| `language_packs.py` | Lexical and grammatical cue normalization per language |
| `ontology.py` | `OntologyRegistry` — versioned entity and flow specifications loaded as data |
| `relations.py` | Typed relation graph construction over registered entities |
| `service.py` | `SkillSemanticDetectionService`, `SemanticScanResult` |

## Notes

- Segmentation preserves raw offsets: a finding points at exact characters, not at a
  re-serialized copy of the text.
- Negation and quotation change a relation, and a quoted attack example in documentation must
  not become a confirmed flow.
- Everything is data-driven from `rules/skill/semantic/`; a new language is a pack, not a
  code path.
- No network, no model, no execution: this module only reads text.
