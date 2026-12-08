"""Public M07 MCP aggregation, scoring, Gate, and monitoring contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, UtcDatetime
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import ClusterRiskScore, FindingConfidence


class McpHardBlockCode(StrEnum):
    MHB_01 = "MHB-01"
    MHB_02 = "MHB-02"
    MHB_03 = "MHB-03"
    MHB_04 = "MHB-04"
    MHB_05 = "MHB-05"
    MHB_06 = "MHB-06"
    MHB_07 = "MHB-07"
    MHB_08 = "MHB-08"


class ConnectionRecommendation(StrEnum):
    BLOCK_CONNECTION = "BLOCK_CONNECTION"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    CONNECT_WITH_GUARDRAILS = "CONNECT_WITH_GUARDRAILS"
    ALLOW_MONITORED = "ALLOW_MONITORED"


class AuditAction(StrEnum):
    BLOCK = "block"
    RESTRICT = "restrict"
    ALLOW = "allow"
    RECOVERY_REQUESTED = "recovery_requested"
    RECOVER = "recover"
    REEVALUATE = "reevaluate"


class McpScoringConfig(ContractModel):
    version: str = Field(default="mcp-scoring-1.1.0", min_length=1)
    evidence_confidences: dict[str, float] = Field(
        default_factory=lambda: {
            "dynamic_side_effect": 0.99,
            "dynamic_canary": 0.99,
            "dynamic_unconfirmed": 0.40,
            "taint_complete": 0.95,
            "ast": 0.90,
            "yara": 0.85,
            "protocol": 0.85,
            "regex": 0.80,
            "llm": 0.65,
        }
    )
    context_coefficients: dict[str, float] = Field(
        default_factory=lambda: {
            "dynamic_triggered": 1.00,
            "remote_direct": 0.90,
            "source_reachable": 0.90,
            "unknown": 0.50,
            "unreachable": 0.10,
        }
    )
    weights: dict[str, float] = Field(
        default_factory=lambda: {
            "impact": 0.30,
            "exploitability": 0.20,
            "reachability": 0.15,
            "privilege_asset": 0.10,
            "evidence": 0.15,
            "autonomy_persistence": 0.10,
        }
    )

    @model_validator(mode="after")
    def validate_v11_formula(self) -> McpScoringConfig:
        required_evidence = {
            "dynamic_side_effect",
            "dynamic_canary",
            "dynamic_unconfirmed",
            "taint_complete",
            "ast",
            "yara",
            "protocol",
            "regex",
            "llm",
        }
        if set(self.evidence_confidences) != required_evidence:
            raise ValueError("MCP evidence confidence configuration is incomplete")
        if any(not 0 <= value <= 1 for value in self.evidence_confidences.values()):
            raise ValueError("MCP evidence confidences must be in [0,1]")
        required_dimensions = {
            "impact",
            "exploitability",
            "reachability",
            "privilege_asset",
            "evidence",
            "autonomy_persistence",
        }
        if set(self.weights) != required_dimensions or abs(sum(self.weights.values()) - 1.0) > 1e-9:
            raise ValueError("six-dimension weights must be complete and total 1.0")
        if any(not 0 <= value <= 1 for value in self.context_coefficients.values()):
            raise ValueError("MCP context coefficients must be in [0,1]")
        return self


class McpAggregationRecord(ContractModel):
    cluster_id: str = Field(min_length=1)
    attack_path_id: str = Field(min_length=1)
    member_finding_ids: tuple[str, ...] = Field(min_length=1)
    static_finding_ids: tuple[str, ...]
    dynamic_finding_ids: tuple[str, ...]
    confirmed_dynamic_finding_ids: tuple[str, ...]
    scoring_units: int = Field(default=1, ge=1, le=1)
    pure_dynamic: bool
    implementation_drift: bool
    calculation_trace: tuple[str, ...] = Field(min_length=1)


class McpHardBlockReason(ContractModel):
    code: McpHardBlockCode
    cluster_ids: tuple[str, ...] = Field(min_length=1)
    finding_ids: tuple[str, ...] = Field(min_length=1)
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    tool: str = Field(min_length=1)
    call_ids: tuple[str, ...] = Field(min_length=1)
    root_causes: tuple[str, ...] = Field(min_length=1)
    explanation: str = Field(min_length=1)
    remediation: tuple[str, ...] = Field(min_length=1)


class ApprovedToolContract(ContractModel):
    tool: str = Field(min_length=1)
    fingerprint: Sha256
    input_schema_hash: Sha256
    output_schema_hash: Sha256 | None = None
    annotations_hash: Sha256


class RuntimeGuardrailPolicy(ContractModel):
    connection_allowed: bool
    test_environment_only: bool
    quarantine_service: bool
    tool_allowlist: tuple[str, ...]
    disabled_high_impact_tools: tuple[str, ...]
    require_user_confirmation: tuple[str, ...]
    isolate_tool_results: bool
    rate_limit_per_minute: int = Field(ge=0)
    require_idempotency_key: tuple[str, ...]
    preserve_evidence: bool
    audit_all_calls: bool = True


class MonitoringPolicy(ContractModel):
    enabled: bool
    approved_tools: tuple[ApprovedToolContract, ...]
    monitor_list_changed: bool = True
    monitor_description_schema_annotations: bool = True
    monitor_permissions_side_effects_authentication: bool = True
    reevaluation_pipeline: tuple[str, ...] = ("M02", "M07")
    triggers: tuple[str, ...] = Field(min_length=1)
    malicious_drift_action: ConnectionRecommendation = ConnectionRecommendation.BLOCK_CONNECTION


class RecoveryApproval(ContractModel):
    approval_id: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    valid_until: UtcDatetime
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class GateAuditRecord(ContractModel):
    action: AuditAction
    recorded_at: UtcDatetime
    actor: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    approval_id: str | None = None


class McpRiskDecision(ContractModel):
    decision_id: str = Field(min_length=1)
    target_hash: Sha256
    scoring_config_version: str = Field(min_length=1)
    aggregations: tuple[McpAggregationRecord, ...]
    finding_confidences: tuple[FindingConfidence, ...]
    cluster_scores: tuple[ClusterRiskScore, ...]
    total_score: float = Field(ge=0, le=100)
    hard_block: bool
    hard_block_reasons: tuple[McpHardBlockReason, ...]
    recovery_blocked: bool
    recommendation: ConnectionRecommendation
    runtime_policy: RuntimeGuardrailPolicy
    monitoring_policy: MonitoringPolicy
    audit_trail: tuple[GateAuditRecord, ...] = Field(min_length=1)
    calculation_trace: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_gate_invariants(self) -> McpRiskDecision:
        if self.hard_block is not bool(self.hard_block_reasons):
            raise ValueError("hard_block must match MHB reasons")
        if (self.hard_block or self.total_score >= 60 or self.recovery_blocked) and (
            self.recommendation is not ConnectionRecommendation.BLOCK_CONNECTION
        ):
            raise ValueError("Hard Block, score >= 60, or unapproved recovery must block")
        if self.recommendation is ConnectionRecommendation.BLOCK_CONNECTION:
            if self.runtime_policy.connection_allowed:
                raise ValueError("blocked connection cannot have an allowing runtime policy")
        elif not self.runtime_policy.connection_allowed:
            raise ValueError("non-blocking recommendation requires an allowing runtime policy")
        return self
