# Rule test matrices

`English` · [中文](README_zh.md) · Parent: [rules](../README.md)

The test inventory that the governance layer uses to decide whether a rule bundle may be
released: which cases exist, what each rule must be exercised against, and which corpus
files are digest-locked.

## Contents

| File | Purpose |
| --- | --- |
| `corpus.yaml` | Corpus manifest: positive, negative, near-negative, evasion, treatment, dynamic, and performance case digests |
| `plus-rule-tests.yaml` | Plans-v2-Plus rule tests: positive and destructive predicates plus metamorphic dimensions (`identity_independence`, `negation_scope`, `sink_trust`) |
| `plus-corpus-dimensions.yaml` | The corpus dimensions the plus tests must cover |

## Notes

- A rule without a test entry cannot be released; the registry checks the list before
  signing.
- Digests pin the corpus, so editing a case without updating the manifest breaks the bundle
  signature — that is the intended failure.
- Metamorphic dimensions state what *must* change a verdict (`MUST_CHANGE`) and what must
  not (`INVARIANT`), which is how semantic rules are prevented from keying on identity.
