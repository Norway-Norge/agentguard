"""Versioned M09 public contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum

from pydantic import ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.security_pipeline.common.contracts import (
    EvidenceConflict,
    HybridAttackPathContract,
    InstructionFlowContract,
    IntentAssessment,
    TaintPathContract,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.evidence.fusion_plus import FusionAuditEntry
from agentshield.agentguard.security_pipeline.evidence.models import (
    AttackPath,
    Finding,
    RootCauseCluster,
    SourceSymbolKind,
    SourceSymbolRole,
)
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import InvocationRecord, ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpRiskDecision
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestCandidate
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import McpRepositoryScanReport
from agentshield.agentguard.security_pipeline.platform.llm.advice.schemas import LlmResolutionAdvice
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import LlmDetectionReviewBatch
from agentshield.agentguard.security_pipeline.platform.llm.security_analysis.schemas import (
    SecurityKeyPointsAnalysis,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import SkillDynamicCandidate
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    BaselineEntry,
    HardBlockAssessment,
    SkillRiskDecision,
)


def utc_now() -> datetime:
    return datetime.now(UTC)


class PlatformModel(ContractModel):
    """Strict M09 contract; API and persistence must reject unknown fields."""

    model_config = ConfigDict(
        extra="forbid",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )


class TaskStatus(StrEnum):
    WAITING = "waiting"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    BUDGET_TERMINATED = "budget_terminated"
    POLICY_BLOCKED = "policy_blocked"


class QueueName(StrEnum):
    STATIC = "static"
    DYNAMIC = "dynamic"


class ReportFormat(StrEnum):
    JSON = "json"
    SARIF = "sarif"
    MARKDOWN = "markdown"


class Role(StrEnum):
    REPORT_READER = "report_reader"
    SCAN_OPERATOR = "scan_operator"
    REMOTE_SCANNER = "remote_scanner"
    BASELINE_APPROVER = "baseline_approver"
    SENSITIVE_EVIDENCE_READER = "sensitive_evidence_reader"
    ADMIN = "admin"


class Actor(PlatformModel):
    actor_id: str = Field(min_length=1)
    roles: frozenset[Role] = Field(min_length=1)

    def has_role(self, role: Role) -> bool:
        return Role.ADMIN in self.roles or role in self.roles


class TaskBudget(PlatformModel):
    max_seconds: float = Field(default=300, gt=0)
    max_calls: int = Field(default=0, ge=0)
    max_bytes: int = Field(default=50_000_000, gt=0)


class HeaderReference(PlatformModel):
    name: str = Field(min_length=1)
    reference: str = Field(pattern=r"^secret-ref://")


class ScanTask(PlatformModel):
    task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    target_type: TargetType
    target_hash: Sha256
    detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE
    rule_version: str = Field(min_length=1)
    scoring_version: str = Field(min_length=1)
    status: TaskStatus
    queue: QueueName
    operator: str = Field(min_length=1)
    input_reference: str | None = Field(default=None, min_length=1)
    target_url: str | None = Field(default=None, pattern=r"^https://")
    transport: str | None = Field(default=None, min_length=1)
    threat_profile: str | None = Field(default=None, min_length=1)
    header_references: tuple[HeaderReference, ...] = ()
    authorization_id: str | None = Field(default=None, min_length=1)
    budget: TaskBudget
    created_at: UtcDatetime = Field(default_factory=utc_now)
    updated_at: UtcDatetime = Field(default_factory=utc_now)
    error_code: str | None = Field(default=None, min_length=1)
    status_reason: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def validate_queue_and_authorization(self) -> ScanTask:
        remote = self.target_type is TargetType.MCP_REMOTE
        if remote is not (self.queue is QueueName.DYNAMIC):
            raise ValueError("remote targets use dynamic queue; source targets use static queue")
        if remote and not self.authorization_id:
            raise ValueError("remote task requires an authorization reference")
        if remote and self.detection_mode is not DetectionMode.ENFORCED_GATE:
            raise ValueError("dynamic remote scans always require enforced Gate mode")
        if not remote and self.authorization_id:
            raise ValueError("static task cannot carry a dynamic authorization reference")
        remote_fields = (
            self.target_url,
            self.transport,
            self.threat_profile,
        )
        if remote and (not all(remote_fields) or self.input_reference):
            raise ValueError("remote task requires URL, transport, and threat profile only")
        if not remote and (
            not self.input_reference or any(remote_fields) or self.header_references
        ):
            raise ValueError("static task requires only a controlled source reference")
        names = [item.name.lower() for item in self.header_references]
        if len(names) != len(set(names)):
            raise ValueError("task header references must have unique names")
        terminal = {
            TaskStatus.FAILED,
            TaskStatus.BUDGET_TERMINATED,
            TaskStatus.POLICY_BLOCKED,
        }
        if self.status in terminal and not (self.error_code and self.status_reason):
            raise ValueError("failed, budget, and policy terminal states require code and reason")
        return self


class BaselineApproval(PlatformModel):
    baseline: BaselineEntry
    approved_rule_version: str = Field(min_length=1)
    approved_target_hash: Sha256

    @model_validator(mode="after")
    def bind_exact_version(self) -> BaselineApproval:
        if self.baseline.target_hash != self.approved_target_hash:
            raise ValueError("approval target hash must exactly match the baseline")
        if self.baseline.rule_version != self.approved_rule_version:
            raise ValueError("approval rule version must exactly match the baseline")
        return self


class AcceptedRisk(PlatformModel):
    finding_id: str = Field(min_length=1)
    baseline_id: str = Field(min_length=1)
    approver: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    compensating_controls: tuple[str, ...] = Field(min_length=1)
    target_hash: Sha256
    rule_version: str = Field(min_length=1)
    expires_at: UtcDatetime


class BlockReference(PlatformModel):
    code: str = Field(min_length=1)
    explanation: str = Field(min_length=1)
    finding_ids: tuple[str, ...] = ()
    call_ids: tuple[str, ...] = ()

    @model_validator(mode="after")
    def require_location(self) -> BlockReference:
        if not self.finding_ids and not self.call_ids:
            raise ValueError("each block reason must locate a Finding or dynamic call")
        return self


class FindingCounts(PlatformModel):
    raw: int = Field(ge=0)
    baseline_accepted: int = Field(ge=0)
    active: int = Field(ge=0)
    attention: int = Field(default=0, ge=0)
    formal: int = Field(default=0, ge=0)
    candidate: int = Field(default=0, ge=0)
    informational: int = Field(default=0, ge=0)
    scored: int = Field(default=0, ge=0)


class AttributionStatus(StrEnum):
    CONFIRMED = "confirmed"
    INFERRED = "inferred"


class RiskFunction(PlatformModel):
    """A source function, tool, or shell command associated with active risk."""

    qualified_name: str = Field(min_length=1)
    function_name: str = Field(min_length=1)
    function_kind: SourceSymbolKind
    relative_path: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int | None = Field(default=None, ge=1)
    language: str = Field(min_length=1)
    roles: tuple[SourceSymbolRole, ...] = Field(min_length=1)
    mcp_tool_names: tuple[str, ...] = ()
    source_excerpt: str | None = Field(default=None, min_length=1, max_length=512)
    attribution_status: AttributionStatus
    confidence: Confidence
    max_severity: Severity
    finding_ids: tuple[str, ...] = Field(min_length=1)
    rule_ids: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def validate_range(self) -> RiskFunction:
        if self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("risk function end line cannot precede its start line")
        return self


class RiskScoreBreakdown(PlatformModel):
    cluster_id: str = Field(min_length=1)
    attack_path_id: str = Field(min_length=1)
    finding_ids: tuple[str, ...] = Field(min_length=1)
    cluster_confidence: float = Field(ge=0.0, le=1.0)
    independent_engine_count: int = Field(ge=1)
    dimensions: dict[str, int]
    dimension_evidence: dict[str, tuple[str, ...]]
    base_score: float = Field(ge=0.0, le=100.0)
    mitigation_level: int = Field(ge=0, le=5)
    mitigation_evidence: tuple[str, ...]
    mitigated_score: float = Field(ge=0.0, le=100.0)
    occurrence_multiplier: float = Field(ge=1.0, le=1.35)
    final_score: float = Field(ge=0.0, le=100.0)

    @model_validator(mode="after")
    def validate_dimensions(self) -> RiskScoreBreakdown:
        expected = {
            "impact",
            "exploitability",
            "reachability",
            "privilege_asset",
            "evidence",
            "autonomy_persistence",
        }
        if set(self.dimensions) != expected or set(self.dimension_evidence) != expected:
            raise ValueError("score breakdown must contain all six scoring dimensions")
        if any(not 0 <= self.dimensions[key] <= 5 for key in expected):
            raise ValueError("score dimension values must be between zero and five")
        if any(not self.dimension_evidence[key] for key in expected):
            raise ValueError("each score dimension must reference its evidence")
        return self


class AnalysisNote(PlatformModel):
    finding_id: str = Field(min_length=1)
    completeness: str = Field(min_length=1)
    taint_state: str
    unknown_reason: str | None = None
    truncation_reason: str | None = None


class VersionEvidence(PlatformModel):
    rule_bundle: str = Field(min_length=1)
    scoring_config: str = Field(min_length=1)
    llm_model: str | None = None
    llm_review_prompt: str | None = None
    llm_advice_prompt: str | None = None
    target_hash: Sha256
    requested_rule_bundle: str | None = None
    resolved_rule_bundle: str | None = None
    engine_versions: dict[str, str] = Field(default_factory=dict)
    cluster_algorithm_version: str | None = None
    executed_components: tuple[dict[str, JsonValue], ...] = ()
    schema_version: str = "1.3.0"

    @model_validator(mode="after")
    def validate_executed_components(self) -> VersionEvidence:
        names = [str(item.get("engine")) for item in self.executed_components if item.get("engine")]
        if len(names) != len(set(names)):
            raise ValueError("executed component ledger cannot duplicate engines")
        if any(
            self.engine_versions.get(str(item.get("engine"))) != str(item.get("engine_version"))
            for item in self.executed_components
            if item.get("engine")
            and item.get("engine_version")
            and str(item.get("component_kind", "analyzer")) == "analyzer"
        ):
            raise ValueError("component ledger and engine version map must agree")
        return self


class ToolSnapshotDiff(PlatformModel):
    before_stage: str = Field(min_length=1)
    after_stage: str = Field(min_length=1)
    added_tools: tuple[str, ...]
    removed_tools: tuple[str, ...]
    changed_tools: tuple[str, ...]


class TraceCoverage(PlatformModel):
    expected_trace_ids: tuple[str, ...]
    included_trace_ids: tuple[str, ...]

    @model_validator(mode="after")
    def require_complete_trace(self) -> TraceCoverage:
        if (
            not self.expected_trace_ids
            or len(self.expected_trace_ids) != len(set(self.expected_trace_ids))
            or set(self.expected_trace_ids) != set(self.included_trace_ids)
        ):
            raise ValueError("calculation trace coverage must be exactly 100%")
        return self


class ScanEvidenceBundle(PlatformModel):
    findings: tuple[Finding, ...]
    clusters: tuple[RootCauseCluster, ...]
    attack_paths: tuple[AttackPath, ...]
    taint_paths: tuple[TaintPathContract, ...]
    instruction_flows: tuple[InstructionFlowContract, ...] = ()
    hybrid_attack_paths: tuple[HybridAttackPathContract, ...] = ()
    uncertainty_assessments: tuple[UncertaintyAssessment, ...] = ()
    evidence_conflicts: tuple[EvidenceConflict, ...] = ()
    fusion_audit: tuple[FusionAuditEntry, ...] = ()
    analysis_runs: tuple[dict[str, JsonValue], ...] = ()
    dynamic_invocations: tuple[InvocationRecord, ...] = ()
    tool_snapshots: tuple[ToolSnapshotSet, ...] = ()
    dynamic_candidates: tuple[DynamicTestCandidate, ...] = ()
    skill_dynamic_candidates: tuple[SkillDynamicCandidate, ...] = ()
    mcp_repository_report: McpRepositoryScanReport | None = None

    @model_validator(mode="after")
    def validate_references(self) -> ScanEvidenceBundle:
        finding_ids = {item.finding_id for item in self.findings}
        if any(
            not set(cluster.member_finding_ids).issubset(finding_ids) for cluster in self.clusters
        ):
            raise ValueError("clusters must reference persisted findings")
        if any(
            not set(path.member_finding_ids).issubset(finding_ids) for path in self.attack_paths
        ):
            raise ValueError("attack paths must reference persisted findings")
        targets = {
            *(item.target_hash for item in self.instruction_flows),
            *(item.target_hash for item in self.hybrid_attack_paths),
            *(item.target_hash for item in self.uncertainty_assessments),
        }
        finding_targets = {item.target_hash for item in self.findings}
        if len(targets) > 1 or (targets and finding_targets and targets != finding_targets):
            raise ValueError("Plus evidence must belong to the Finding target")
        flow_ids = {item.flow_id for item in self.instruction_flows}
        taint_ids = {item.path_id for item in self.taint_paths}
        uncertainty_ids = {item.assessment_id for item in self.uncertainty_assessments}
        if any(
            not set(path.instruction_flow_ids).issubset(flow_ids)
            or not set(path.taint_path_ids).issubset(taint_ids)
            or not set(path.finding_ids).issubset(finding_ids)
            or not set(path.uncertainty_assessment_ids).issubset(uncertainty_ids)
            for path in self.hybrid_attack_paths
        ):
            raise ValueError("hybrid paths must resolve every persisted evidence reference")
        return self


RiskDecision = SkillRiskDecision | McpRiskDecision


class StoredScanResult(PlatformModel):
    task: ScanTask
    evidence: ScanEvidenceBundle
    decision: RiskDecision | None = None
    intent_assessment: IntentAssessment | None = None
    rule_bundle_version: str = Field(min_length=1)
    llm_model: str | None = None
    llm_detection_review: LlmDetectionReviewBatch | None = None
    resolution_advice: LlmResolutionAdvice | None = None
    security_analysis: SecurityKeyPointsAnalysis | None = None

    @model_validator(mode="after")
    def require_same_target(self) -> StoredScanResult:
        classification_only = (
            self.task.detection_mode is DetectionMode.CLASSIFICATION_ONLY
        )
        if classification_only and self.decision is not None:
            raise ValueError("classification-only results cannot contain a Gate decision")
        if not classification_only and self.decision is None:
            raise ValueError("advisory and enforced Gate results require a decision")
        if classification_only and self.intent_assessment is None:
            raise ValueError("classification-only results require an intent assessment")
        if classification_only and (
            self.llm_detection_review is not None or self.resolution_advice is not None
        ):
            raise ValueError("classification-only results cannot contain Gate review or advice")
        if self.decision is not None and self.decision.target_hash != self.task.target_hash:
            raise ValueError("decision and task target hashes must match")
        if (
            self.security_analysis is not None
            and self.security_analysis.target_hash != self.task.target_hash
        ):
            raise ValueError("security analysis and task target hashes must match")
        if (
            self.intent_assessment is not None
            and self.intent_assessment.target_hash != self.task.target_hash
        ):
            raise ValueError("intent assessment and task target hashes must match")
        if any(item.target_hash != self.task.target_hash for item in self.evidence.findings):
            raise ValueError("all findings must belong to the task target")
        if any(item.target_type is not self.task.target_type for item in self.evidence.findings):
            raise ValueError("all findings must use the task target type")
        plus_targets = {
            *(item.target_hash for item in self.evidence.instruction_flows),
            *(item.target_hash for item in self.evidence.hybrid_attack_paths),
            *(item.target_hash for item in self.evidence.uncertainty_assessments),
        }
        if plus_targets and plus_targets != {self.task.target_hash}:
            raise ValueError("all Plus evidence must belong to the task target")
        declared_hash = getattr(self.decision, "decision_hash", None)
        if (
            self.resolution_advice is not None
            and declared_hash is not None
            and self.resolution_advice.decision_hash != declared_hash
        ):
            raise ValueError("Advice must reference the frozen decision")
        return self


class ScanReport(PlatformModel):
    schema_version: str = "1.8.0"
    report_id: str = Field(pattern=r"^report_[a-f0-9]{24}$")
    task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    target_type: TargetType
    target_hash: Sha256
    detection_mode: DetectionMode
    overall_score: float = Field(ge=0, le=100)
    risk_level: str = Field(min_length=1)
    recommendation: str = Field(min_length=1)
    intent_assessment: IntentAssessment | None = None
    hard_block: bool
    hard_block_reasons: tuple[BlockReference, ...]
    hard_block_candidates: tuple[HardBlockAssessment, ...] = ()
    finding_counts: FindingCounts
    findings: tuple[Finding, ...]
    score_breakdown: tuple[RiskScoreBreakdown, ...] = ()
    risk_functions: tuple[RiskFunction, ...] = ()
    unattributed_finding_count: int = Field(default=0, ge=0)
    clusters: tuple[RootCauseCluster, ...]
    attack_paths: tuple[AttackPath, ...]
    taint_paths: tuple[TaintPathContract, ...]
    instruction_flows: tuple[InstructionFlowContract, ...] = ()
    hybrid_attack_paths: tuple[HybridAttackPathContract, ...] = ()
    uncertainty_assessments: tuple[UncertaintyAssessment, ...] = ()
    evidence_conflicts: tuple[EvidenceConflict, ...] = ()
    fusion_audit: tuple[FusionAuditEntry, ...] = ()
    analysis_runs: tuple[dict[str, JsonValue], ...] = ()
    llm_detection_review: LlmDetectionReviewBatch | None = None
    resolution_advice: LlmResolutionAdvice | None = None
    security_analysis: SecurityKeyPointsAnalysis | None = None
    decision_hash: Sha256 | None = None
    analysis_summary: dict[str, JsonValue] = Field(default_factory=dict)
    reachability_summary: dict[str, JsonValue] = Field(default_factory=dict)
    dynamic_candidates: tuple[DynamicTestCandidate, ...] = ()
    skill_dynamic_candidates: tuple[SkillDynamicCandidate, ...] = ()
    mcp_repository_report: McpRepositoryScanReport | None = None
    dynamic_invocations: tuple[InvocationRecord, ...]
    tool_snapshots: tuple[ToolSnapshotSet, ...]
    tool_snapshot_diffs: tuple[ToolSnapshotDiff, ...]
    analysis_notes: tuple[AnalysisNote, ...]
    accepted_risks: tuple[AcceptedRisk, ...]
    remediations: tuple[str, ...]
    calculation_trace: tuple[str, ...] = Field(min_length=1)
    trace_coverage: TraceCoverage
    versions: VersionEvidence
    generated_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def validate_report_integrity(self) -> ScanReport:
        if self.detection_mode is DetectionMode.CLASSIFICATION_ONLY:
            if self.recommendation != "CLASSIFICATION_ONLY":
                raise ValueError("classification-only report cannot emit a Gate recommendation")
            if self.hard_block or self.hard_block_reasons or self.decision_hash:
                raise ValueError("classification-only report cannot contain Gate outcomes")
            if self.llm_detection_review is not None or self.resolution_advice is not None:
                raise ValueError("classification-only report cannot contain Gate review or advice")
        if self.hard_block is not bool(self.hard_block_reasons):
            raise ValueError("hard_block must match report reasons")
        if (
            self.security_analysis is not None
            and self.security_analysis.target_hash != self.target_hash
        ):
            raise ValueError("security analysis and report target hashes must match")
        if self.finding_counts.raw != len(self.findings):
            raise ValueError("raw Finding count must match report contents")
        active = sum(item.active for item in self.findings)
        if active != self.finding_counts.active:
            raise ValueError("active Finding count must match report contents")
        tier_counts = {
            "attention": sum(item.evidence_tier.value == "attention" for item in self.findings),
            "formal": sum(item.evidence_tier.value == "formal" for item in self.findings),
            "candidate": sum(item.evidence_tier.value == "candidate" for item in self.findings),
            "informational": sum(
                item.evidence_tier.value == "informational" for item in self.findings
            ),
        }
        declared_tier_total = (
            self.finding_counts.attention
            + self.finding_counts.formal
            + self.finding_counts.candidate
            + self.finding_counts.informational
        )
        if declared_tier_total and (
            self.finding_counts.attention != tier_counts["attention"]
            or self.finding_counts.formal != tier_counts["formal"]
            or self.finding_counts.candidate != tier_counts["candidate"]
            or self.finding_counts.informational != tier_counts["informational"]
            or self.finding_counts.scored != tier_counts["formal"]
        ):
            raise ValueError("evidence-tier counts must be recomputable from report findings")
        finding_ids = {item.finding_id for item in self.findings}
        if any(
            not set(item.finding_ids).issubset(finding_ids)
            for item in self.score_breakdown
        ):
            raise ValueError("score breakdown references an unknown Finding")
        if any(
            not set(function.finding_ids).issubset(finding_ids)
            for function in self.risk_functions
        ):
            raise ValueError("risk functions must reference persisted findings")
        call_ids = {item.call_id for item in self.dynamic_invocations if item.call_id is not None}
        for reason in self.hard_block_reasons:
            if not set(reason.finding_ids).issubset(finding_ids):
                raise ValueError("block reason references an unknown Finding")
            static_finding_refs = {
                item.removeprefix("static:")
                for item in reason.call_ids
                if item.startswith("static:")
            }
            dynamic_call_refs = {
                item for item in reason.call_ids if not item.startswith("static:")
            }
            if not static_finding_refs.issubset(set(reason.finding_ids)):
                raise ValueError("block reason references an unknown static Finding call")
            if not dynamic_call_refs.issubset(call_ids):
                raise ValueError("block reason references an unknown dynamic call")
        for candidate in self.hard_block_candidates:
            if not set(candidate.finding_ids).issubset(finding_ids):
                raise ValueError("Hard Block candidate references an unknown Finding")
        if self.trace_coverage.included_trace_ids != self.calculation_trace:
            raise ValueError("trace coverage must describe the emitted calculation trace")
        if self.resolution_advice is not None and (
            self.decision_hash is None or self.resolution_advice.decision_hash != self.decision_hash
        ):
            raise ValueError("Advice must reference the report's frozen decision hash")
        return self


class PolicyGateResult(PlatformModel):
    task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    target_hash: Sha256
    recommendation: str = Field(min_length=1)
    passed: bool
    exit_code: int = Field(ge=0, le=1)
    hard_block: bool
    reasons: tuple[BlockReference, ...]
    evaluated_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def enforce_hard_block(self) -> PolicyGateResult:
        if self.passed is (self.exit_code == 1):
            raise ValueError("passed and exit code must agree")
        if self.hard_block and (self.passed or self.exit_code != 1):
            raise ValueError("Hard Block must unconditionally fail the policy Gate")
        return self


class AuditAction(StrEnum):
    TASK_CREATED = "task_created"
    STATUS_CHANGED = "status_changed"
    REPORT_READ = "report_read"
    SENSITIVE_EVIDENCE_READ = "sensitive_evidence_read"
    BASELINE_APPROVED = "baseline_approved"
    POLICY_EVALUATED = "policy_evaluated"
    AUDIT_READ = "audit_read"


class AuditEvent(PlatformModel):
    event_id: str = Field(pattern=r"^audit_[a-f0-9]{24}$")
    action: AuditAction
    actor: str = Field(min_length=1)
    task_id: str | None = Field(default=None, pattern=r"^task_[a-f0-9]{24}$")
    authorization_id: str | None = Field(default=None, min_length=1)
    target_hash: Sha256 | None = None
    rule_version: str | None = Field(default=None, min_length=1)
    details: dict[str, str] = Field(default_factory=dict)
    occurred_at: UtcDatetime = Field(default_factory=utc_now)
    previous_hash: Sha256 | None = None
    event_hash: Sha256


class AuditTrail(PlatformModel):
    task_id: str
    chain_valid: bool
    total_event_count: int = Field(ge=0)
    chain_head_hash: Sha256 | None = None
    events: tuple[AuditEvent, ...]
    chain_events: tuple[AuditEvent, ...]
