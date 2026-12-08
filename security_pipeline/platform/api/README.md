# Platform REST API (M09)

`English` · [中文](README_zh.md) · Parent: [platform](../README.md)

The HTTP surface: strict request contracts plus one router that validates identity and
permissions, then delegates every detection, scoring, storage, and reporting call. There is
no detector, no scoring formula, and no SQL in this directory.

## Contents

| File | Purpose |
| --- | --- |
| `schemas.py` | `SourceInput`, `StaticScanRequest`, `RemoteScanRequest`, `SkillDynamicAuthorizationRequest`, `SkillBatchScanItem`, `SkillBatchScanResponse` |
| `router.py` | `create_router`, `current_actor` — the `/api/v1` routes for scans, tasks, reports, findings, Gate, evidence, and authorizations |

## Notes

- Requests are rejected before work starts: an unauthorized remote target never reaches a
  queue, and a static task cannot carry a dynamic authorization reference.
- Identity travels in `X-Actor` / `X-Roles`; the router resolves roles but the application
  layer re-checks them, because a route can be mounted by another host application.
- Upload routes accept multipart with `file`, `target_hash`, `rule_version`, and
  `scoring_version`; the hash is verified before staging.
