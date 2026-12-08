# Contracts v1

`English` · [中文](README_zh.md) · Parent: [contracts](../README.md)

The first published contract revision: enums and models describing registered agents,
assets, relations, detection layers, and decisions, plus a small registry used to
enumerate the revision.

## Contents

| File | Purpose |
| --- | --- |
| `base.py` | Shared primitives: `SCHEMA_VERSION` (1.1.0), `ContractModel`, `JsonValue`, `Confidence`, `UtcDatetime`, `NonNegativeInt`/`NonNegativeFloat` |
| `enums.py` | 14 enumerations: `AssetType`, `AgentConnectionMode`, `DetectionLayer`, `DecisionAction`, `Severity`, `FindingStatus`, `FindingVerification`, `ReachabilityStatus`, `PolicyStage`, `PolicyState`, `SensitiveDataClass`, `TaintLabel`, `SourceTrust`, `ModelDecisionInfluence` |
| `models.py` | 18 record models: `AgentScope`, `AttributeSource`, `AgentRegistration`, `StackFrame`, `Asset`, `AssetRelation`, `AgentSecurityEvent`, `AgentEventEnvelope`, `ComponentFingerprint`, `ComponentTrafficObservation`, `ComponentDetection`, `Signal`, `Decision`, `Finding`, `PolicyTestCase`, `Policy`, `Evidence`, `ModelUsage` |
| `registry.py` | `CONTRACT_TYPES` — the 14 payload types, so a consumer can enumerate the revision |
| `__init__.py` | Re-exports the revision's public surface |

## Notes

- Models are frozen: a constructed contract is immutable, so a layer cannot mutate the
  record it was handed.
- Unknown fields are *ignored*, not rejected (`extra="ignore"`). A producer cannot assume an
  older consumer will see fields it added.
- `schema_version` must be `MAJOR.MINOR.PATCH` and the major must be `1`; a `2.x` producer
  fails at construction instead of being silently accepted.
- Timestamps must carry a timezone and are normalized to UTC; `Confidence` is constrained to
  `0.0..1.0`.
- Business invariants are encoded, not documented only: a scope selects `agent_ids` or
  `deployment_wide` but not both; `last_seen` cannot precede `first_seen`; a relation cannot
  point at itself; schema 1.1+ events require `evidence_hash`; `component.session` events
  require `component_session_id`; a `Decision`'s signals must share its agent/trace/event and
  its model-usage references; `REWRITE`, `QUARANTINE`, and `KILL_SWITCH` require a policy
  signature plus authorization references; `ModelUsage` must reference a job or a trace.
- Enumerations are string-valued (`StrEnum`), so they survive JSON round-trips and database
  storage without a codec.
