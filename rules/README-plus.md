# Plans V2 Plus rule governance

The `skill/semantic` packs contain ontology types, flow specifications, and language normalization
cues. They must not contain complete corpus sentences, file identities, hashes, expected snapshots,
or cyber-range identifiers. `skill/semantic/hardblocks.policy.yaml` is interpreted through typed field
predicates; production code must not branch on a policy ID.

Every rule change requires a `RuleTestSpec`, grouped generalization tests, semantic-preserving and
semantic-changing mutations, and an independent Release Holdout receipt. The Holdout content and
seed remain outside the development workspace.
