# Repositories

`English` · [中文](README_zh.md) · Parent: [storage](../README.md)

The persistence port and its two adapters. They store contracts exactly as the pipeline
produced them, including the hash chain on audit events.

## Contents

| File | Purpose |
| --- | --- |
| `base.py` | `PlatformRepository` — the port the application layer depends on |
| `memory.py` | In-memory adapter for tests; same semantics, no durability |
| `sqlite.py` | `SQLitePlatformRepository` — durable adapter with transaction-scoped writes |

## Notes

- Both adapters satisfy the same contract tests, so a test that passes in memory must pass in
  SQLite unless durability itself is the behaviour under test.
- Audit events are hash-chained on append; the adapter verifies the previous hash instead of
  trusting the caller.
- Secrets are stored as references, never as values.
