"""Public M08 rule-governance, release, and metric contracts."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.contracts.v1.base import UtcDatetime
from agentshield.agentguard.security_pipeline.common.enums import TaintState, TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.input_context.models import Sha256

_SEMVER = r"^\d+\.\d+\.\d+$"
_RULE_ID = r"^[A-Z][A-Z0-9_-]{2,127}$"


class GovernanceModel(BaseModel):
    """Strict immutable base so unknown governance fields cannot be published."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )

    schema_version: str = Field(default="1.1.0", pattern=_SEMVER)


class RuleKind(StrEnum):
    DETECTION = "detection"
    SOURCE = "source"
    SINK = "sink"
    TRANSFORM = "transform"
    GUARD = "guard"
    SANITIZER = "sanitizer"
    DECLASSIFIER = "declassifier"
    SUMMARY = "summary"


class TestKind(StrEnum):
    POSITIVE = "positive"
    NEGATIVE = "negative"
    NEAR_NEGATIVE = "near_negative"
    EVASION = "evasion"
    DYNAMIC = "dynamic"
    PERFORMANCE = "performance"
    TREATMENT_VALID = "treatment_valid"
    TREATMENT_MISSING_PRECONDITION = "treatment_missing_precondition"
    TREATMENT_WRONG_SINK = "treatment_wrong_sink"
    TREATMENT_BYPASS = "treatment_bypass"


class CorpusLayer(StrEnum):
    SKILL_MALICIOUS = "skill_malicious"
    SKILL_HIGH_PRIVILEGE = "skill_high_privilege"
    DOCUMENTATION_FIXTURE = "documentation_fixture"
    MCP_SOURCE = "mcp_source"
    MCP_DYNAMIC = "mcp_dynamic"
    EVASION = "evasion"
    TAINT_SEMANTICS = "taint_semantics"
    PERFORMANCE = "performance"


class CalibrationSource(StrEnum):
    LABELED_DATA = "labeled_data"
    FAMILY_PRIOR = "family_prior"


class ReleaseStage(StrEnum):
    DRAFT = "draft"
    SHADOW = "shadow"
    CANARY = "canary"
    PRODUCTION = "production"
    ROLLED_BACK = "rolled_back"


class TestReference(GovernanceModel):
    test_id: str = Field(min_length=1)
    kind: TestKind


class TreatmentSemantics(GovernanceModel):
    kind: RuleKind
    input_labels: tuple[str, ...] = Field(min_length=1)
    source_trust: tuple[str, ...] = Field(min_length=1)
    applicable_sinks: tuple[str, ...] = Field(min_length=1)
    preconditions: tuple[str, ...] = Field(min_length=1)
    output_state: TaintState
    output_labels: tuple[str, ...] = Field(min_length=1)
    confidence_delta: float = Field(ge=-1.0, le=1.0)
    proof_requirements: tuple[str, ...] = Field(min_length=1)
    control_flow_requirements: tuple[str, ...] = Field(min_length=1)
    failure_state: TaintState
    unknown_state: TaintState
    frameworks: tuple[str, ...] = Field(min_length=1)
    framework_versions: tuple[str, ...] = Field(min_length=1)
    known_bypasses: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_treatment_semantics(self) -> TreatmentSemantics:
        treatment_kinds = {
            RuleKind.TRANSFORM,
            RuleKind.GUARD,
            RuleKind.SANITIZER,
            RuleKind.DECLASSIFIER,
        }
        if self.kind not in treatment_kinds:
            raise ValueError("treatment semantics require a treatment rule kind")
        if self.failure_state not in {TaintState.TAINTED, TaintState.UNKNOWN}:
            raise ValueError("treatment failure cannot produce a safe state")
        if self.unknown_state is not TaintState.UNKNOWN:
            raise ValueError("uncertain treatment must produce UNKNOWN")
        if self.kind is RuleKind.TRANSFORM:
            if not set(self.input_labels).issubset(self.output_labels):
                raise ValueError("Transform must preserve every input label")
            if self.output_state not in {TaintState.TAINTED, TaintState.UNKNOWN}:
                raise ValueError("Transform cannot be configured as implicit cleaning")
        return self


class RuleDefinition(GovernanceModel):
    rule_id: str = Field(pattern=_RULE_ID)
    name: str = Field(min_length=1)
    engine: AnalyzerEngine
    targets: tuple[TargetType, ...] = Field(min_length=1)
    kind: RuleKind
    category: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    severity: Severity
    c_i: float = Field(ge=0.0, le=1.0)
    languages: tuple[str, ...] = Field(min_length=1)
    sources: tuple[str, ...] = Field(min_length=1)
    sinks: tuple[str, ...] = Field(min_length=1)
    constraints: tuple[str, ...] = Field(min_length=1)
    exclusions: tuple[str, ...] = Field(min_length=1)
    remediation: tuple[str, ...] = Field(min_length=1)
    version: str = Field(pattern=_SEMVER)
    owner: str = Field(min_length=1)
    tests: tuple[TestReference, ...] = Field(min_length=1)
    treatment: TreatmentSemantics | None = None

    @model_validator(mode="after")
    def validate_kind_and_tests(self) -> RuleDefinition:
        treatment_kinds = {
            RuleKind.TRANSFORM,
            RuleKind.GUARD,
            RuleKind.SANITIZER,
            RuleKind.DECLASSIFIER,
        }
        if (self.kind in treatment_kinds) is not (self.treatment is not None):
            raise ValueError("treatment metadata must exist exactly for treatment rules")
        if self.treatment and self.treatment.kind is not self.kind:
            raise ValueError("rule kind and treatment kind must match")
        test_ids = [item.test_id for item in self.tests]
        if len(test_ids) != len(set(test_ids)):
            raise ValueError("rule test references must be unique")
        kinds = {item.kind for item in self.tests}
        if not {TestKind.POSITIVE, TestKind.NEGATIVE}.issubset(kinds):
            raise ValueError("every rule requires positive and negative tests")
        if self.severity in {Severity.HIGH, Severity.CRITICAL} and not {
            TestKind.NEAR_NEGATIVE,
            TestKind.EVASION,
        }.issubset(kinds):
            raise ValueError("HIGH/CRITICAL rules require near-negative and evasion tests")
        if self.kind in treatment_kinds and not {
            TestKind.TREATMENT_VALID,
            TestKind.TREATMENT_MISSING_PRECONDITION,
            TestKind.TREATMENT_WRONG_SINK,
            TestKind.TREATMENT_BYPASS,
        }.issubset(kinds):
            raise ValueError("treatment rules require valid, missing, wrong-sink, and bypass tests")
        return self


class ScoringPolicy(GovernanceModel):
    config_id: str = Field(min_length=1)
    version: str = Field(pattern=_SEMVER)
    target: str = Field(pattern=r"^(skill|mcp)$")
    llm_trust: float = Field(ge=0.0, le=1.0)
    context_coefficients: dict[str, float] = Field(min_length=1)
    clustering_threshold: float = Field(ge=0.0, le=1.0)
    six_dimension_weights: dict[str, float] = Field(min_length=6, max_length=6)
    mitigation_coefficients: dict[str, float] = Field(min_length=1)
    hard_blocks: tuple[str, ...] = Field(min_length=1)
    risk_thresholds: dict[str, float] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_v11(self) -> ScoringPolicy:
        dimensions = {
            "impact",
            "exploitability",
            "reachability",
            "privilege_asset",
            "evidence",
            "autonomy_persistence",
        }
        if set(self.six_dimension_weights) != dimensions:
            raise ValueError("scoring policy requires the exact six dimensions")
        if abs(sum(self.six_dimension_weights.values()) - 1.0) > 1e-9:
            raise ValueError("six-dimension weights must total 1.0")
        coefficient_values = (
            *self.context_coefficients.values(),
            *self.six_dimension_weights.values(),
            *self.mitigation_coefficients.values(),
        )
        if any(not 0.0 <= value <= 1.0 for value in coefficient_values):
            raise ValueError("scoring coefficients must be in [0,1]")
        return self


class DynamicTemplate(GovernanceModel):
    template_id: str = Field(min_length=1)
    version: str = Field(pattern=_SEMVER)
    threat: str = Field(min_length=1)
    isolated: bool
    uses_synthetic_canary: bool
    rollback_required: bool
    oracle: str = Field(min_length=1)
    max_calls: int = Field(ge=1, le=10)
    timeout_seconds: float = Field(gt=0.0, le=60.0)

    @model_validator(mode="after")
    def validate_dynamic_safety(self) -> DynamicTemplate:
        if not (self.isolated and self.uses_synthetic_canary and self.rollback_required):
            raise ValueError("dynamic templates require isolation, Canary, and rollback")
        return self


class TaintRiskMatrix(GovernanceModel):
    matrix_id: str = Field(min_length=1)
    version: str = Field(pattern=_SEMVER)
    target: str = Field(pattern=r"^(skill|mcp)$")
    label_sink_risk: dict[str, int] = Field(min_length=1)
    default_risk: int = Field(ge=0, le=5)

    @model_validator(mode="after")
    def validate_risk_values(self) -> TaintRiskMatrix:
        if any(not 0 <= value <= 5 for value in self.label_sink_risk.values()):
            raise ValueError("taint risk matrix values must be in [0,5]")
        return self


class TaintTransitionAssertion(GovernanceModel):
    input_labels: tuple[str, ...] = Field(min_length=1)
    output_labels: tuple[str, ...] = Field(min_length=1)
    expected_state: TaintState
    untreated_labels: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_propagation(self) -> TaintTransitionAssertion:
        if not set(self.untreated_labels).issubset(self.output_labels):
            raise ValueError("untreated labels must continue to propagate")
        return self


class CorpusCase(GovernanceModel):
    test_id: str = Field(min_length=1)
    layer: CorpusLayer
    kind: TestKind
    rule_ids: tuple[str, ...] = Field(min_length=1)
    sample_ref: str = Field(min_length=1)
    sample_sha256: Sha256
    expected_match: bool
    isolated: bool = False
    uses_synthetic_canary: bool = False
    rollback_verified: bool = False
    taint_assertion: TaintTransitionAssertion | None = None

    @model_validator(mode="after")
    def validate_case_safety(self) -> CorpusCase:
        if self.kind is TestKind.DYNAMIC or self.layer is CorpusLayer.MCP_DYNAMIC:
            if not (self.isolated and self.uses_synthetic_canary and self.rollback_verified):
                raise ValueError("dynamic corpus cases require isolation, Canary, and rollback")
        return self


class CalibrationRecord(GovernanceModel):
    rule_id: str = Field(pattern=_RULE_ID)
    rule_version: str = Field(pattern=_SEMVER)
    source: CalibrationSource
    dataset_version: str = Field(pattern=_SEMVER)
    true_positive: int = Field(ge=0)
    false_positive: int = Field(ge=0)
    true_negative: int = Field(ge=0)
    false_negative: int = Field(ge=0)
    family_prior: float | None = Field(default=None, ge=0.0, le=1.0)
    temporary: bool = False

    @model_validator(mode="after")
    def validate_provenance(self) -> CalibrationRecord:
        labeled = (
            self.true_positive + self.false_positive + self.true_negative + self.false_negative
        )
        if self.source is CalibrationSource.LABELED_DATA and labeled == 0:
            raise ValueError("labeled calibration requires observations")
        if self.source is CalibrationSource.FAMILY_PRIOR:
            if self.family_prior is None or not self.temporary:
                raise ValueError("family prior calibration must be explicit and temporary")
        return self


class VersionLock(GovernanceModel):
    bundle_version: str = Field(pattern=_SEMVER)
    scoring_versions: dict[str, str] = Field(min_length=1)
    corpus_version: str = Field(pattern=_SEMVER)
    calibration_version: str = Field(pattern=_SEMVER)


class RuleBundleManifest(GovernanceModel):
    bundle_id: str = Field(min_length=1)
    version_lock: VersionLock
    rule_versions: dict[str, str] = Field(min_length=1)
    dynamic_template_versions: dict[str, str] = Field(min_length=1)
    taint_risk_matrix_versions: dict[str, str] = Field(min_length=1)
    runtime_rule_hashes: dict[str, Sha256] = Field(default_factory=dict)
    content_digest: Sha256
    signature: Sha256
    signed_by: str = Field(min_length=1)
    created_at: UtcDatetime


class RuleBundle(GovernanceModel):
    manifest: RuleBundleManifest
    rules: tuple[RuleDefinition, ...] = Field(min_length=1)
    scoring: tuple[ScoringPolicy, ...] = Field(min_length=1)
    dynamic_templates: tuple[DynamicTemplate, ...] = Field(min_length=1)
    taint_risk_matrices: tuple[TaintRiskMatrix, ...] = Field(min_length=1)
    corpus: tuple[CorpusCase, ...] = Field(min_length=1)
    calibrations: tuple[CalibrationRecord, ...] = Field(min_length=1)


class ValidationResult(GovernanceModel):
    compiled: bool
    unit_tests_passed: bool
    regression_tests_passed: bool
    errors: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_result(self) -> ValidationResult:
        passed = self.compiled and self.unit_tests_passed and self.regression_tests_passed
        if passed is bool(self.errors):
            raise ValueError("validation errors must exist exactly when validation failed")
        return self


class MetricObservation(GovernanceModel):
    case_id: str = Field(min_length=1)
    metric: str = Field(min_length=1)
    expected_positive: bool
    observed_positive: bool


class PerformanceObservation(GovernanceModel):
    case_id: str = Field(min_length=1)
    duration_seconds: float = Field(ge=0.0)
    completed: bool


class ReproducibilityObservation(GovernanceModel):
    case_id: str = Field(min_length=1)
    first_digest: Sha256
    replay_digest: Sha256
    calculation_trace_complete: bool


class MetricResult(GovernanceModel):
    metric: str = Field(min_length=1)
    value: float = Field(ge=0.0)
    threshold: float = Field(ge=0.0)
    comparator: str = Field(pattern=r"^(gte|lte)$")
    passed: bool
    numerator: int = Field(ge=0)
    denominator: int = Field(ge=0)


class ReleaseMetrics(GovernanceModel):
    results: tuple[MetricResult, ...] = Field(min_length=1)
    performance: tuple[PerformanceObservation, ...] = Field(min_length=1)
    correctness_observation_count: int = Field(ge=1)

    @property
    def passed(self) -> bool:
        return all(item.passed for item in self.results)


class ReplayComparison(GovernanceModel):
    old_version: str = Field(pattern=_SEMVER)
    new_version: str = Field(pattern=_SEMVER)
    corpus_version: str = Field(pattern=_SEMVER)
    total_cases: int = Field(ge=1)
    changed_cases: tuple[str, ...]
    old_digest: Sha256
    new_digest: Sha256


class ReleaseAudit(GovernanceModel):
    from_stage: ReleaseStage
    to_stage: ReleaseStage
    actor: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    recorded_at: UtcDatetime


class RuleReleaseReport(GovernanceModel):
    release_id: str = Field(min_length=1)
    bundle_manifest: RuleBundleManifest
    stage: ReleaseStage
    previous_stable_version: str | None = Field(default=None, pattern=_SEMVER)
    change_reason: str = Field(min_length=1)
    compatibility_strategy: str = Field(min_length=1)
    validation: ValidationResult
    metrics: ReleaseMetrics
    replay: ReplayComparison
    audits: tuple[ReleaseAudit, ...] = Field(min_length=1)
    release_allowed: bool
    result_digest: Sha256
    created_at: UtcDatetime

    @model_validator(mode="after")
    def validate_release_decision(self) -> RuleReleaseReport:
        expected = (
            self.stage is ReleaseStage.PRODUCTION
            and self.validation.compiled
            and self.validation.unit_tests_passed
            and self.validation.regression_tests_passed
            and self.metrics.passed
        )
        if self.release_allowed is not expected:
            raise ValueError("release_allowed must be derived from stage, validation, and metrics")
        return self


class ReleaseCandidate(GovernanceModel):
    bundle: RuleBundle
    stage: ReleaseStage = ReleaseStage.DRAFT
    change_reason: str = Field(min_length=1)
    compatibility_strategy: str = Field(min_length=1)
    validation: ValidationResult
    metrics: ReleaseMetrics
    replay: ReplayComparison
    audits: tuple[ReleaseAudit, ...] = ()
    previous_stable_version: str | None = Field(default=None, pattern=_SEMVER)
    expected_rollback_digest: Sha256 | None = None


class HoldoutReceipt(GovernanceModel):
    schema_version: str = "1.2.0"
    issuer: str = Field(min_length=1)
    suite_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    total: int = Field(gt=0)
    passed: int = Field(ge=0)
    failed: int = Field(ge=0)
    invariant_failures: int = Field(ge=0)
    sensitive_detail_included: bool = False
    issued_at: UtcDatetime
    receipt_signature: str = Field(min_length=16)

    @model_validator(mode="after")
    def valid_aggregate(self) -> HoldoutReceipt:
        if self.passed + self.failed != self.total:
            raise ValueError("Holdout aggregate counts must equal total")
        if self.sensitive_detail_included:
            raise ValueError("developer receipt cannot expose Holdout instances")
        return self


class HoldoutReleaseDecision(GovernanceModel):
    schema_version: str = "1.2.0"
    allowed: bool
    reasons: tuple[str, ...] = Field(min_length=1)
    holdout_suite_hash: str | None = None


def utc_now() -> datetime:
    """Separate clock seam for deterministic callers and tests."""

    from datetime import UTC

    return datetime.now(UTC)
