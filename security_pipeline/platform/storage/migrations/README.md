# SQL migrations

`English` · [中文](README_zh.md) · Parent: [storage](../README.md)

Packaged schema migrations for the SQLite adapter. They are applied in filename order at
startup, and the applied version is recorded, so an older database is upgraded exactly once.

## Contents

| File | Purpose |
| --- | --- |
| `001_initial.sql` | Initial schema: tasks, findings, evidence, reports, baselines, audit events, and their indexes |

## Notes

- Migrations are append-only. Correcting a released migration means adding the next one.
- Each file must be idempotent-safe under the recorded version check; the runner applies a
  file only when its version is newer than the recorded one.
- No migration may drop a column that a released report references.
