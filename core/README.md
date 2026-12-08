# Core utilities

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Shared runtime helpers that every detection layer imports: stable content-derived
identifiers and secret redaction. The package holds no detection logic, performs no I/O
at import time, and contains no target-specific constants.

## Contents

| File | Purpose |
| --- | --- |
| `ids.py` | `canonical_sha256` for stable hashing of structured data, `stable_id` for deterministic identifiers, `new_sortable_id` for time-ordered IDs |
| `redaction.py` | `redact_mapping`, `redact_for_logging`, `redact_secret_text`, `redact_secret_payload`, and `contains_plaintext_secret` for the log/report/prompt boundary |

## Rules

- Identifiers are derived from content, never from absolute paths, timestamps, or process
  state, so the same input always produces the same ID across machines.
- Redaction removes values but keeps references (authorization IDs, secret names) so audit
  records stay meaningful.
- Nothing here may raise on malformed input; callers treat redaction as a boundary that must
  not fail open.
