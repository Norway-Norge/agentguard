# LLM boundary

`English` · [中文](README_zh.md) · Parent: [platform](../README.md)

The only place the product talks to a language model. One no-tool JSON provider, one
redaction boundary, and three purpose-isolated consumers: detection review, resolution
advice, and security key-point analysis.

## Contents

| File | Purpose |
| --- | --- |
| `base.py` | `LlmProvider`, `HttpJsonLlmProvider`, `LlmPurpose`, `classify_llm_error` — minimal no-tool JSON transport |
| `redaction.py` | Redaction aliases for the data-egress boundary |
| [`review/`](review/README.md) | Detection review: bounded, evidence-only verdicts |
| [`advice/`](advice/README.md) | Post-decision remediation advice |
| [`security_analysis/`](security_analysis/README.md) | Structured security key-point summaries |

## Rules

- Prompts are versioned files, not string concatenation in service code.
- A model may only annotate evidence it was given. It cannot create a finding, change a
  score, or clear a hard block.
- Every call is bounded in size, time, and retries, and every failure degrades to a
  deterministic fallback rather than to an empty success.
- Model output is untrusted input: it is parsed into a strict schema and rejected on any
  unknown field.
