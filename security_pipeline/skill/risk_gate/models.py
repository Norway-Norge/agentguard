"""**公开 M04 风险评估与安装 Gate 合约**."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.contracts.v1.base import ContractModel, UtcDatetime
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class RiskLevel(StrEnum):
    LOW = "LOW"
    GUARDED = "GUARDED"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class InstallRecommendation(StrEnum):
    SAFE = "SAFE"
    SAFE_WITH_WARNING = "SAFE_WITH_WARNING"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    DO_NOT_INSTALL = "DO_NOT_INSTALL"


class GatePolicyMode(StrEnum):
    AUDIT_ONLY = "AUDIT_ONLY"
    BALANCED = "BALANCED"
    HIGH_ASSURANCE = "HIGH_ASSURANCE"


class LlmVerdict(StrEnum):
    CONFIRMED = "confirmed"
    DENIED = "denied"
    INCONCLUSIVE = "inconclusive"
    UNAVAILABLE = "unavailable"


class HardBlockCode(StrEnum):
    HB_01 = "HB-01"
    HB_02 = "HB-02"
    HB_03 = "HB-03"
    HB_04 = "HB-04"
    HB_05 = "HB-05"
    HB_06 = "HB-06"
    HB_07 = "HB-07"


class HardBlockStatus(StrEnum):
    NOT_APPLICABLE = "NOT_APPLICABLE"
    CANDIDATE = "CANDIDATE"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    CONTEXT_EXCLUDED = "CONTEXT_EXCLUDED"
    VERIFIED = "VERIFIED"


class HardBlockEvidenceLevel(StrEnum):
    DETECTOR_ONLY = "L1_DETECTOR_ONLY"
    CORROBORATED = "L2_CORROBORATED"
    PATH_PROVEN = "L3_PATH_PROVEN"
    DYNAMIC_CONFIRMED = "L4_DYNAMIC_CONFIRMED"


class ScoringConfig(ContractModel):
    version: str = Field(default="skill-scoring-1.1.0", min_length=1)
    llm_trust: float = Field(default=0.65, ge=0.0, le=1.0)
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
    context_coefficients: dict[str, float] = Field(
        default_factory=lambda: {
            "automatic": 1.00,
            "business_entry": 0.90,
            "user_invoked": 0.80,
            "test": 0.50,
            "example": 0.40,
            "documentation": 0.20,
            "unreachable": 0.10,
        }
    )

    @model_validator(mode="after")
    def validate_formula_configuration(self) -> ScoringConfig:
        required = {
            "impact",
            "exploitability",
            "reachability",
            "privilege_asset",
            "evidence",
            "autonomy_persistence",
        }
        if set(self.weights) != required or abs(sum(self.weights.values()) - 1.0) > 1e-9:
            raise ValueError("six-dimension weights must be complete and total 1.0")
        if any(not 0.0 <= item <= 1.0 for item in self.context_coefficients.values()):
            raise ValueError("context coefficients must be in [0,1]")
        return self


class BaselineEntry(ContractModel):
    baseline_id: str = Field(min_length=1)
    target_hash: Sha256
    rule_id: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    finding_fingerprint: str = Field(min_length=1)
    location_fingerprint: Sha256
    severity: Severity
    approved_at: UtcDatetime
    expires_at: UtcDatetime
    approver: str | None = None
    code_hash: Sha256 | None = None
    reason: str | None = None
    compensating_controls: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_approval(self) -> BaselineEntry:
        if self.expires_at <= self.approved_at:
            raise ValueError("baseline expiry must be after approval")
        if self.severity in {Severity.HIGH, Severity.CRITICAL} and not (
            self.approver
            and self.code_hash == self.target_hash
            and self.reason
            and self.compensating_controls
        ):
            raise ValueError(
                "HIGH/CRITICAL baseline requires approver, matching code hash, "
                "reason, expiry, and compensating controls"
            )
        return self


class BaselineAudit(ContractModel):
    finding_id: str = Field(min_length=1)
    baseline_id: str | None = None
    accepted: bool
    reason: str = Field(min_length=1)
    checked_before_scoring: bool = True


class LlmReview(ContractModel):
    finding_id: str = Field(min_length=1)
    verdict: LlmVerdict
    probability: float = Field(default=0.0, ge=0.0, le=1.0)
    model: str | None = None
    reason: str | None = None

    @model_validator(mode="after")
    def validate_availability(self) -> LlmReview:
        if self.verdict is LlmVerdict.UNAVAILABLE and self.probability != 0.0:
            raise ValueError("unavailable LLM review must have zero probability")
        return self


class FindingConfidence(ContractModel):
    finding_id: str = Field(min_length=1)
    c_i: float = Field(ge=0.0, le=1.0)
    k_i: float = Field(ge=0.0, le=1.0)
    static_confidence: float = Field(ge=0.0, le=1.0)
    llm_verdict: LlmVerdict
    llm_probability: float = Field(ge=0.0, le=1.0)
    final_confidence: float = Field(ge=0.0, le=1.0)
    filtered: bool
    applicability: str = Field(
        default="OPERATIONAL_CONTEXT",
        pattern=r"^(OPERATIONAL_CONTEXT|REFERENCE_CONTEXT|UNKNOWN_CONTEXT)$",
    )
    corroboration_coefficient: float = Field(default=1.0, ge=0.0, le=1.0)
    calculation_trace: tuple[str, ...] = Field(min_length=1)


class SixDimensionScore(ContractModel):
    impact: int = Field(ge=0, le=5)
    exploitability: int = Field(ge=0, le=5)
    reachability: int = Field(ge=0, le=5)
    privilege_asset: int = Field(ge=0, le=5)
    evidence: int = Field(ge=0, le=5)
    autonomy_persistence: int = Field(ge=0, le=5)
    evidence_sources: dict[str, tuple[str, ...]]

    @model_validator(mode="after")
    def require_dimension_evidence(self) -> SixDimensionScore:
        expected = {
            "impact",
            "exploitability",
            "reachability",
            "privilege_asset",
            "evidence",
            "autonomy_persistence",
        }
        if set(self.evidence_sources) != expected or any(
            not self.evidence_sources[item] for item in expected
        ):
            raise ValueError("every scoring dimension requires explicit evidence")
        return self


class ClusterRiskScore(ContractModel):
    cluster_id: str = Field(min_length=1)
    attack_path_id: str = Field(min_length=1)
    member_finding_ids: tuple[str, ...] = Field(min_length=1)
    cluster_confidence: float = Field(ge=0.0, le=1.0)
    independent_engine_count: int = Field(ge=1)
    independent_reachable_count: int = Field(ge=0)
    dimensions: SixDimensionScore
    base_score: float = Field(ge=0.0, le=100.0)
    mitigation_level: int = Field(ge=0, le=5)
    mitigation_evidence: tuple[str, ...]
    mitigated_score: float = Field(ge=0.0, le=100.0)
    occurrence_multiplier: float = Field(ge=1.0, le=1.35)
    final_score: float = Field(ge=0.0, le=100.0)
    calculation_trace: tuple[str, ...] = Field(min_length=1)


class HardBlockReason(ContractModel):
    code: HardBlockCode
    cluster_id: str = Field(min_length=1)
    finding_ids: tuple[str, ...] = Field(min_length=1)
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    explanation: str = Field(min_length=1)


class HardBlockAssessment(ContractModel):
    code: HardBlockCode
    status: HardBlockStatus
    evidence_level: HardBlockEvidenceLevel
    cluster_id: str = Field(min_length=1)
    finding_ids: tuple[str, ...] = Field(min_length=1)
    evidence_ids: tuple[str, ...] = Field(min_length=1)
    matched_predicates: tuple[str, ...] = Field(min_length=1)
    missing_predicates: tuple[str, ...] = ()
    context_exclusions: tuple[str, ...] = ()
    explanation: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_assessment(self) -> HardBlockAssessment:
        if self.status is HardBlockStatus.VERIFIED and self.missing_predicates:
            raise ValueError("verified Hard Block cannot have missing predicates")
        if self.status is HardBlockStatus.CONTEXT_EXCLUDED and not self.context_exclusions:
            raise ValueError("context-excluded Hard Block requires exclusion evidence")
        return self


class SkillRiskDecision(ContractModel):
    decision_id: str = Field(min_length=1)
    target_hash: Sha256
    scoring_config_version: str = Field(min_length=1)
    active_finding_ids: tuple[str, ...]
    accepted_finding_ids: tuple[str, ...]
    llm_filtered_finding_ids: tuple[str, ...]
    baseline_audit: tuple[BaselineAudit, ...]
    finding_confidences: tuple[FindingConfidence, ...]
    cluster_scores: tuple[ClusterRiskScore, ...]
    total_score: float = Field(ge=0.0, le=100.0)
    risk_level: RiskLevel
    hard_block: bool
    hard_block_reasons: tuple[HardBlockReason, ...]
    hard_block_candidates: tuple[HardBlockAssessment, ...] = ()
    recommendation: InstallRecommendation
    calculation_trace: tuple[str, ...] = Field(min_length=1)
    intent_disposition: str = "NO_RELEVANT_RISK_DETECTED"
    uncertainty_reason_codes: tuple[str, ...] = ()
    gate_policy_mode: GatePolicyMode = GatePolicyMode.BALANCED
    decision_hash: str = Field(default="0" * 64, pattern=r"^[a-f0-9]{64}$")

    @model_validator(mode="after")
    def validate_gate_invariants(self) -> SkillRiskDecision:
        if self.hard_block is not bool(self.hard_block_reasons):
            raise ValueError("hard_block must match the presence of reasons")
        if self.hard_block and self.recommendation is not InstallRecommendation.DO_NOT_INSTALL:
            raise ValueError("Hard Block must unconditionally prevent installation")
        if any(
            item.status in {HardBlockStatus.VERIFIED, HardBlockStatus.NOT_APPLICABLE}
            for item in self.hard_block_candidates
        ):
            raise ValueError("candidate list may contain only unresolved or excluded assessments")
        if set(self.active_finding_ids).intersection(self.accepted_finding_ids):
            raise ValueError("active and baseline-accepted findings must be disjoint")
        return self
