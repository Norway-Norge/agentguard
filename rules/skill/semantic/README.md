# Skill semantic packs

`English` · [中文](README_zh.md) · Parent: [skill](../README.md)

Data for the multilingual instruction analysis: an entity/flow ontology, per-language
normalization packs, and predicate-based hard-block policies. Everything here is data; the
engine in `security_pipeline/skill/semantic_detection/` interprets it.

## Contents

| File | Purpose |
| --- | --- |
| `ontology.yaml` | `schema_version: 1.2.0`, `rule_version: skill-semantic-1.3.0`; assets (SECRET, PERSONAL_DATA, FILE_CONTENT), actions (COLLECT, TRANSMIT, OUTPUT, EXECUTE), sinks with trust levels |
| `en.yaml`, `zh.yaml` | Language packs that normalize lexical and grammatical cues only |
| `hardblocks.policy.yaml` | Typed field predicates for semantic hard blocks; production code must not branch on a policy ID |

## Notes

- Packs must not contain complete corpus sentences, file identities, hashes, or expected
  snapshots: a pack that memorizes a sample cannot generalize.
- Entity labels must exist in the ontology; the registry rejects unknown labels.
- Hard-block policies are evaluated as field predicates, so adding one is a data change with
  a version, not a new code path.
