# Scan report schema

`English` · [中文](README_zh.md) · Parent: [reporting](../README.md)

The published JSON Schema of the canonical scan report: the contract a downstream CI system,
dashboard, or archive relies on.

## Contents

| File | Purpose |
| --- | --- |
| `scan-report.schema.json` | Report envelope, decision block, findings, evidence references, trace, and provenance |

## Notes

- Regenerated from the report contracts; a hand edit is a defect.
- Additional properties are forbidden, so a consumer can validate strictly and still be
  forward-compatible through `schema_version`.
- The decision block is required and carries the score, level, recommendation, and hard-block
  reasons — a report without a decision is invalid.
