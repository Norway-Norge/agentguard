# M07 MCP risk aggregation and connection Gate

`English` · [中文](README_zh.md)

This package consumes M02 root-cause clusters. It does not run scanners and does
not count individual Findings as independent attack chains.

The Gate:

1. records static/dynamic membership for each M02 cluster and keeps implementation
   drift as an independent chain;
2. applies versioned `c_i` and `k_i` calibration without an analyzer reliability
   multiplier;
3. reuses M04 six-dimension, mitigation, reachable-location, and decaying-chain
   formulas, adding MCP remote-call, authentication, asset, Oracle, and drift
   evidence;
4. evaluates MHB-01 through MHB-08 from structured Findings and successful Oracle
   evidence;
5. emits one of four connection recommendations with concrete allowlist,
   confirmation, result-isolation, idempotency, rate-limit, quarantine, and audit
   policy;
6. pins approved Tool fingerprints and requires M02/M07 reevaluation on unauthorized
   changes. Recovery from a previous block requires a non-expired approval and is
   appended to the audit trail.
