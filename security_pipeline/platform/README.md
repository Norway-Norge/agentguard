# M09 engineering boundary

`English` · [中文](README_zh.md)

`platform/` exposes M01-M08 results as tasks, persistence, reports, policy decisions,
approvals, and audit records.

- `api/` validates requests and permissions, then delegates to the application service.
  It contains no detector or scoring implementation.
- `application/` owns task state, separate static/dynamic queues, report orchestration,
  approval validation, and policy Gate evaluation.
- `storage/` provides a repository port plus lossless in-memory and SQLite adapters.
  SQLite schema changes are packaged under `storage/migrations/`.
- `reporting/` derives JSON, SARIF, and Markdown from one canonical `ScanReport`.
- `security.py` provides role checks, authorization references, deterministic redaction,
  retention policy, and hash-chained audit events.

Static workers have no network/dynamic execution permission. Dynamic workers use a
different queue and an authorization reference bound to the exact target URL, target
hash, threat profile, expiry, and allowed Header references; neither worker writes the
database directly.

## Permission matrix

| Capability | Required role |
|---|---|
| Read task/report/Finding/Gate | `report_reader` (task status also allows `scan_operator`) |
| Submit Skill/MCP source scan | `scan_operator` |
| Submit MCP remote scan | `remote_scanner` plus matching unexpired authorization |
| Approve Baseline | `baseline_approver` |
| Read dynamic evidence | `sensitive_evidence_reader` |

`admin` includes all roles. Reports contain only evidence summaries. Raw Authorization,
Cookie, API keys, tokens, passwords, private keys, client secrets, and credentials are
redacted before persistence. Authorization IDs and secret references remain auditable,
but the referenced values never enter M09 contracts.

The administration frontend must use read-only task/report/Finding/Gate routes. When
authentication is not configured, the application must bind to a trusted local network
interface and must not be exposed to an untrusted network.

## Retention defaults

Tasks are retained for 90 days, reports for 365 days, dynamic evidence for 30 days, and
hash-chained audit events for 730 days. A deployment may shorten these periods but
must not disable redaction before persistence.
