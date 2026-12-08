# M06 MCP remote dynamic detection

`English` · [中文](README_zh.md)

This package implements the authorization-gated remote execution boundary described
by the M06 V1.1 plan.

`DynamicMcpDetectionService` accepts only an M01 `MCP_REMOTE` context and a matching
execution authorization. It performs no I/O before that fail-closed check. Real MCP,
sandbox, snapshot, rollback, and cleanup operations are supplied through
`DynamicMcpTransport`; this keeps the detector independent from any target or cyber
range.

The service:

1. enforces the authorization window, transport, policy reference, isolation policy,
   and total/per-Tool budgets;
2. exhausts MCP pagination and fingerprints normalized Tool contracts;
3. generates deterministic baseline, boundary, and adversarial cases from real
   schemas and optional M05 candidates;
4. uses synthetic canaries and only confirms findings from returned data or measured
   side effects;
5. compares T0/T1/T2 snapshots and suppresses approved changes;
6. hands dynamic observations to the M02 evidence service and always requests
   rollback/cleanup after permitted execution.

Destructive Tools are schema-only while `safe_mode` is enabled. Actual destructive
calls require both `safe_mode=False` in M01 and
`ExecutionAuthorization.destructive_calls_authorized=True`.
