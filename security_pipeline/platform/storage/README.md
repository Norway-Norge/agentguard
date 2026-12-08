# Persistence

`English` · [中文](README_zh.md) · Parent: [platform](../README.md)

One port, two adapters: an in-memory repository for tests and a SQLite repository for
deployments. Both must round-trip every M09 contract losslessly.

## Contents

| Path | Purpose |
| --- | --- |
| [`repositories/`](repositories/README.md) | `PlatformRepository` port plus the memory and SQLite adapters |
| [`migrations/`](migrations/README.md) | Packaged SQL migrations for the SQLite schema |

## Notes

- The port is written in contract terms, not SQL terms: an adapter may not leak a database
  detail into the application layer.
- "Lossless" is tested: findings, taint paths, traces, reports, baselines, and hash-chained
  audit events must survive a write/read cycle unchanged.
- Workers never write directly; they emit results and the application service persists them.
