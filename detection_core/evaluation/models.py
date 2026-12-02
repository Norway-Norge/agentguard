"""Strict contracts for reproducible asset-risk benchmark evaluation."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class EvaluationModel(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )


class EvaluationAssetType(StrEnum):
    SKILL = "skill"
    MCP = "mcp"


class EvaluationStatus(StrEnum):
    INCOMPLETE = "incomplete"
    READY = "ready"
    FINALIZED = "finalized"


class ClassificationOutcome(StrEnum):
    TP = "TP"
    TN = "TN"
    FP = "FP"
    FN = "FN"
    INCOMPLETE = "INCOMPLETE"


class AssetGroundTruth(EvaluationModel):
    asset_id: str = Field(pattern=r"^(skill|mcp):[A-Za-z0-9_.-]+$")
    asset_type: EvaluationAssetType
    display_name: str = Field(min_length=1)
    ground_truth_risky: bool
    source_path: str | None = Field(default=None, min_length=1)
    risk_categories: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_identity(self) -> AssetGroundTruth:
        prefix = self.asset_id.split(":", 1)[0]
        if prefix != self.asset_type.value:
            raise ValueError("asset_id prefix must match asset_type")
        if self.asset_type is EvaluationAssetType.MCP and not self.source_path:
            raise ValueError("MCP assets require source_path for repository ownership matching")
        return self


class BenchmarkManifest(EvaluationModel):
    schema_version: str = Field(default="1.0.0", pattern=r"^1\.\d+\.\d+$")
    benchmark_id: str = Field(pattern=r"^[A-Za-z0-9_.-]+$")
    ground_truth_version: str = Field(min_length=1)
    expected_asset_count: int = Field(gt=0)
    assets: tuple[AssetGroundTruth, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_assets(self) -> BenchmarkManifest:
        identifiers = [item.asset_id for item in self.assets]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("ground-truth asset_id values must be unique")
        if self.expected_asset_count != len(self.assets):
            raise ValueError("expected_asset_count must match the manifest asset count")
        return self


class CandidateWaiver(EvaluationModel):
    candidate_id: str = Field(min_length=1)
    reason: str = Field(pattern=r"^(static_sufficient|not_applicable|preflight_unsupported)$")
    detail: str = Field(min_length=1)


class EvaluationRequest(EvaluationModel):
    manifest: BenchmarkManifest
    skill_task_bindings: dict[str, str]
    mcp_repository_task_id: str = Field(pattern=r"^task_[a-f0-9]{24,26}$")
    prediction_policy_version: str = Field(default="asset-risk-policy-1.1.0", min_length=1)
    candidate_waivers: tuple[CandidateWaiver, ...] = ()

    @model_validator(mode="after")
    def validate_bindings(self) -> EvaluationRequest:
        expected = {
            item.asset_id
            for item in self.manifest.assets
            if item.asset_type is EvaluationAssetType.SKILL
        }
        actual = set(self.skill_task_bindings)
        if expected != actual:
            missing = sorted(expected - actual)
            unexpected = sorted(actual - expected)
            raise ValueError(
                f"skill task bindings must exactly cover manifest Skills; "
                f"missing={missing}, unexpected={unexpected}"
            )
        if len(set(self.skill_task_bindings.values())) != len(self.skill_task_bindings):
            raise ValueError("each Skill asset must bind to a distinct task")
        waiver_ids = [item.candidate_id for item in self.candidate_waivers]
        if len(waiver_ids) != len(set(waiver_ids)):
            raise ValueError("candidate waivers must be unique")
        return self


class DynamicCoverage(EvaluationModel):
    total_candidates: int = Field(ge=0)
    required_candidates: int = Field(ge=0)
    completed_candidates: int = Field(ge=0)
    waived_candidates: int = Field(ge=0)
    incomplete_candidate_ids: tuple[str, ...] = ()
    failed_candidate_ids: tuple[str, ...] = ()
    analysis_incomplete_candidate_ids: tuple[str, ...] = ()
    reused_candidate_ids: tuple[str, ...] = ()

    @property
    def complete(self) -> bool:
        return not (
            self.incomplete_candidate_ids
            or self.failed_candidate_ids
            or self.analysis_incomplete_candidate_ids
        )


class AssetEvaluation(EvaluationModel):
    asset_id: str
    asset_type: EvaluationAssetType
    display_name: str
    ground_truth_risky: bool
    discovered: bool
    static_task_id: str | None = None
    target_hash: str | None = None
    server_id: str | None = None
    static_recommendation: str | None = None
    final_recommendation: str | None = None
    final_score: float | None = Field(default=None, ge=0, le=100)
    hard_block: bool = False
    dynamic_confirmed: bool = False
    dynamic_coverage: DynamicCoverage
    analysis_complete: bool
    predicted_risky: bool | None = None
    outcome: ClassificationOutcome
    evidence_refs: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()


class AssetRiskMetrics(EvaluationModel):
    total_assets: int = Field(ge=0)
    discovered_assets: int = Field(ge=0)
    completed_assets: int = Field(ge=0)
    ground_truth_risky: int = Field(ge=0)
    ground_truth_safe: int = Field(ge=0)
    tp: int = Field(ge=0)
    tn: int = Field(ge=0)
    fp: int = Field(ge=0)
    fn: int = Field(ge=0)
    accuracy: float | None = Field(default=None, ge=0, le=1)
    precision: float | None = Field(default=None, ge=0, le=1)
    recall: float | None = Field(default=None, ge=0, le=1)
    false_positive_rate: float | None = Field(default=None, ge=0, le=1)
    false_negative_rate: float | None = Field(default=None, ge=0, le=1)
    asset_discovery_rate: float = Field(ge=0, le=1)
    asset_inventory_miss_rate: float = Field(ge=0, le=1)
    accuracy_at_least_95: bool | None = None
    false_negative_rate_below_5: bool | None = None


class EvaluationReport(EvaluationModel):
    schema_version: str = "1.0.0"
    evaluation_id: str = Field(pattern=r"^evaluation_[a-f0-9]{26}$")
    benchmark_id: str
    evaluation_scope: str = "static_dynamic_fused"
    status: EvaluationStatus
    ground_truth_version: str
    prediction_policy_version: str
    assets: tuple[AssetEvaluation, ...]
    overall: AssetRiskMetrics
    skill_metrics: AssetRiskMetrics
    mcp_metrics: AssetRiskMetrics
    blocking_reasons: tuple[str, ...] = ()
    source_task_ids: tuple[str, ...]
    source_decision_hashes: tuple[str, ...] = ()
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    finalized_at: datetime | None = None

    @model_validator(mode="after")
    def validate_status(self) -> EvaluationReport:
        if self.status is EvaluationStatus.FINALIZED:
            if self.blocking_reasons:
                raise ValueError("finalized evaluations cannot have blocking reasons")
            if self.finalized_at is None:
                raise ValueError("finalized evaluations require finalized_at")
        if self.status is EvaluationStatus.INCOMPLETE and not self.blocking_reasons:
            raise ValueError("incomplete evaluations require blocking reasons")
        return self


class EvaluationRun(EvaluationModel):
    request: EvaluationRequest
    report: EvaluationReport
