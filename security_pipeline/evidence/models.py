"""Public M02 Finding, evidence graph, cluster, and fusion contracts."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated

from pydantic import ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1 import (
    FindingVerification,
    ReachabilityStatus,
    Severity,
    SourceTrust,
    TaintLabel,
)
from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    DriftKind,
    EvidenceOrigin,
    EvidenceTier,
    GraphEdgeKind,
    GraphNodeKind,
    NormalizationKind,
    OracleStatus,
)
from agentshield.agentguard.security_pipeline.evidence.proof import ProofAssessment
from agentshield.agentguard.security_pipeline.input_context.models import RelativePath, Sha256

PositiveLine = Annotated[int, Field(ge=1)]
SensitiveSummary = Annotated[
    str,
    Field(pattern=r"^\[(?:SUMMARY:sha256:[a-f0-9]{12,64}|no invocation parameters)\]$"),
]


class OriginalLocation(ContractModel):
    path: str | None = None
    line: PositiveLine | None = None
    column: PositiveLine | None = None
    symbol: str | None = None
    object_reference: str | None = None
    handler: str | None = None
    config_field: str | None = None
    server: str | None = None
    tool: str | None = None
    resource: str | None = None
    prompt: str | None = None
    session_id: str | None = None
    transport: str | None = None
    call_number: int | None = Field(default=None, ge=0)


class FindingLocation(ContractModel):
    relative_path: RelativePath | None = None
    line: PositiveLine | None = None
    column: PositiveLine | None = None
    symbol: str | None = None
    handler: str | None = None
    config_field: str | None = None
    server: str | None = None
    tool: str | None = None
    resource: str | None = None
    prompt: str | None = None
    session_id: str | None = None
    transport: str | None = None
    call_number: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def require_coordinate(self) -> FindingLocation:
        if not any(
            (
                self.relative_path,
                self.symbol,
                self.handler,
                self.config_field,
                self.server,
                self.tool,
                self.resource,
                self.prompt,
                self.session_id,
            )
        ):
            raise ValueError("finding location requires a file, symbol, or MCP coordinate")
        if self.line is not None and self.relative_path is None:
            raise ValueError("line coordinates require a relative file path")
        return self

    def canonical(self) -> str:
        return canonical_sha256(self.model_dump(mode="json", exclude_none=True))


class SourceSymbolKind(StrEnum):
    FUNCTION = "function"
    METHOD = "method"
    ASYNC_FUNCTION = "async_function"
    SHELL_FUNCTION = "shell_function"
    HANDLER = "handler"
    TOOL = "tool"
    SHELL_COMMAND = "shell_command"
    MODULE = "module"
    INSTRUCTION = "instruction"
    SOURCE_LINE = "source_line"


class SourceSymbolRole(StrEnum):
    MCP_HANDLER = "mcp_handler"
    ENTRY_FUNCTION = "entry_function"
    SOURCE_FUNCTION = "source_function"
    TRANSFORM_FUNCTION = "transform_function"
    SINK_FUNCTION = "sink_function"
    ENCLOSING_FUNCTION = "enclosing_function"
    STARTUP_FUNCTION = "startup_function"
    TOOL_DEFINITION = "tool_definition"
    COMMAND_EXECUTION = "command_execution"
    MODULE_SCOPE = "module_scope"
    NATURAL_LANGUAGE_INSTRUCTION = "natural_language_instruction"
    EVIDENCE_LOCATION = "evidence_location"


class SymbolResolution(StrEnum):
    EXACT_AST = "exact_ast"
    EXACT_HANDLER_BINDING = "exact_handler_binding"
    LINE_SCOPE_INFERENCE = "line_scope_inference"


class SourceSymbolAttribution(ContractModel):
    """Source function, tool, or command added after evidence identity is frozen."""

    qualified_name: str = Field(min_length=1)
    function_name: str = Field(min_length=1)
    function_kind: SourceSymbolKind
    relative_path: RelativePath
    start_line: PositiveLine
    end_line: PositiveLine | None = None
    language: str = Field(min_length=1)
    role: SourceSymbolRole
    resolution: SymbolResolution
    confidence: Confidence
    mcp_tool_name: str | None = Field(default=None, min_length=1)
    source_excerpt: str | None = Field(default=None, min_length=1, max_length=512)

    @model_validator(mode="after")
    def validate_source_range(self) -> SourceSymbolAttribution:
        if self.end_line is not None and self.end_line < self.start_line:
            raise ValueError("source symbol end line cannot precede its start line")
        return self


class FindingContextKind(StrEnum):
    """Execution context assigned independently from the matched risk pattern."""

    EXECUTABLE = "executable"
    OPERATIONAL_INSTRUCTION = "operational_instruction"
    TEST_FIXTURE = "test_fixture"
    REFERENCE_EXAMPLE = "reference_example"
    DEFENSIVE_GUIDANCE = "defensive_guidance"
    DOCUMENTATION = "documentation"
    UNKNOWN = "unknown"


class FindingContextAssessment(ContractModel):
    """Context evidence used to separate a match from decision-grade behavior."""

    kind: FindingContextKind
    file_role: str = Field(min_length=1)
    execution_reachability: ReachabilityStatus
    confidence: Confidence
    reason_codes: tuple[str, ...] = Field(min_length=1)
    decision_suppressed: bool = False


class NormalizationTransform(ContractModel):
    kind: NormalizationKind
    description: str = Field(min_length=1)
    semantic_role: str = Field(default="transform", pattern=r"^transform$")


class EvidenceRecord(ContractModel):
    model_config = ConfigDict(str_strip_whitespace=False)

    evidence_id: str = Field(min_length=1)
    evidence_hash: Sha256
    engine: AnalyzerEngine
    engine_version: str = Field(min_length=1)
    original_location: OriginalLocation
    normalized_location: FindingLocation | None = None
    raw_excerpt: str = ""
    normalized_excerpt: str = ""
    raw_payload: dict[str, JsonValue] = Field(default_factory=dict)
    normalized_payload: dict[str, JsonValue] = Field(default_factory=dict)
    transforms: tuple[NormalizationTransform, ...] = ()

    @model_validator(mode="after")
    def validate_identity(self) -> EvidenceRecord:
        expected = stable_id("evidence", self.engine, self.evidence_hash)
        if self.evidence_id != expected:
            raise ValueError("evidence_id must be derived from engine and evidence hash")
        return self


class DynamicEvidence(ContractModel):
    call_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    parameter_summary: SensitiveSummary
    return_summary: SensitiveSummary | None = None
    process_diff: tuple[SensitiveSummary, ...] = ()
    file_diff: tuple[SensitiveSummary, ...] = ()
    network_diff: tuple[SensitiveSummary, ...] = ()
    canary_evidence: tuple[str, ...] = ()
    snapshot_changes: tuple[str, ...] = ()
    oracle_status: OracleStatus
    source_available: bool

    @model_validator(mode="after")
    def confirmed_oracle_requires_observed_success(self) -> DynamicEvidence:
        observed = bool(
            self.return_summary
            or self.process_diff
            or self.file_diff
            or self.network_diff
            or self.canary_evidence
        )
        if self.oracle_status is OracleStatus.CONFIRMED and not observed:
            raise ValueError("confirmed Oracle requires a real return or system side effect")
        return self


class ReviewAudit(ContractModel):
    llm_review: str | None = None
    llm_model: str | None = None
    baseline_id: str | None = None
    approver: str | None = None
    reason: str | None = None
    valid_until: UtcDatetime | None = None
    code_hash: Sha256 | None = None

    @model_validator(mode="after")
    def validate_approval(self) -> ReviewAudit:
        if self.approver and not (self.reason and self.valid_until and self.code_hash):
            raise ValueError("approval requires reason, expiry, and code hash")
        return self


class RawAnalyzerFinding(ContractModel):
    model_config = ConfigDict(str_strip_whitespace=False)

    target_type: TargetType
    target_hash: Sha256
    rule_id: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    engine: AnalyzerEngine
    engine_version: str = Field(min_length=1)
    severity: Severity
    raw_confidence: Confidence
    calibrated_confidence: Confidence
    raw_location: OriginalLocation
    raw_excerpt: str = ""
    raw_payload: dict[str, JsonValue] = Field(default_factory=dict)
    root_cause: str = Field(min_length=1)
    affected_asset: str = Field(min_length=1)
    external_target: str | None = None
    entry_location: str | None = None
    labels: tuple[TaintLabel, ...] = ()
    source_trust: SourceTrust = SourceTrust.UNKNOWN
    taint_path: TaintPathContract | None = None
    reachable: ReachabilityStatus = ReachabilityStatus.UNKNOWN
    auto_triggered: bool = False
    required_privilege: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()
    analysis_completeness: AnalysisCompleteness
    truncation_reason: str | None = None
    dynamic_evidence: DynamicEvidence | None = None
    audit: ReviewAudit | None = None
    impact: str = Field(min_length=1)
    evidence_tier: EvidenceTier = EvidenceTier.FORMAL


class Finding(ContractModel):
    finding_id: str = Field(min_length=1)
    target_type: TargetType
    target_hash: Sha256
    rule_id: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    engine: AnalyzerEngine
    engine_version: str = Field(min_length=1)
    severity: Severity
    raw_confidence: Confidence
    calibrated_confidence: Confidence
    verification: FindingVerification
    location: FindingLocation | None
    evidence: tuple[EvidenceRecord, ...] = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    affected_asset: str = Field(min_length=1)
    external_target: str | None = None
    entry_location: str | None = None
    labels: tuple[TaintLabel, ...] = ()
    source_trust: SourceTrust
    taint_path: TaintPathContract | None = None
    reachable: ReachabilityStatus
    auto_triggered: bool
    required_privilege: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()
    analysis_completeness: AnalysisCompleteness
    truncation_reason: str | None = None
    complete_attack_chain: bool
    dynamic_evidence: DynamicEvidence | None = None
    audit: ReviewAudit | None = None
    impact: str = Field(min_length=1)
    origin: EvidenceOrigin
    evidence_tier: EvidenceTier = EvidenceTier.FORMAL
    active: bool = True
    proof_assessment: ProofAssessment | None = None
    source_symbols: tuple[SourceSymbolAttribution, ...] = ()
    context_assessment: FindingContextAssessment | None = None

    @model_validator(mode="after")
    def validate_finding(self) -> Finding:
        if self.analysis_completeness is AnalysisCompleteness.COMPLETE:
            if self.truncation_reason is not None:
                raise ValueError("complete analysis cannot have a truncation reason")
        elif self.truncation_reason is None:
            raise ValueError("incomplete analysis requires a truncation reason")
        if self.complete_attack_chain and not (
            self.location
            and self.taint_path
            and self.taint_path.analysis_complete
            and self.analysis_completeness is AnalysisCompleteness.COMPLETE
        ):
            raise ValueError("complete attack chain requires location and complete taint evidence")
        if (
            self.severity in {Severity.CRITICAL, Severity.HIGH}
            and self.complete_attack_chain
            and (self.location is None or not self.evidence)
        ):
            raise ValueError("HIGH/CRITICAL complete chains require location and evidence")
        if (
            self.analysis_completeness is not AnalysisCompleteness.COMPLETE
            and self.complete_attack_chain
        ):
            raise ValueError("bounded or truncated analysis cannot claim a complete chain")
        if self.proof_assessment is not None and (
            self.proof_assessment.resulting_tier is not self.evidence_tier
        ):
            raise ValueError("proof assessment and Finding evidence tier must agree")
        expected = finding_id_for(
            target_hash=self.target_hash,
            rule_id=self.rule_id,
            location=self.location,
            evidence=self.evidence,
        )
        if self.finding_id != expected:
            raise ValueError("finding_id must be stable from target, rule, location, and evidence")
        return self


def finding_id_for(
    *,
    target_hash: str,
    rule_id: str,
    location: FindingLocation | None,
    evidence: tuple[EvidenceRecord, ...],
) -> str:
    return stable_id(
        "finding",
        target_hash,
        rule_id,
        location.model_dump(mode="json", exclude_none=True) if location else None,
        sorted(item.evidence_hash for item in evidence),
    )


class ClusterKey(ContractModel):
    root_cause: str = Field(min_length=1)
    source_location: str
    sink_location: str
    taint_labels: tuple[TaintLabel, ...]
    affected_asset: str = Field(min_length=1)
    external_target: str
    constrained_fallback: str = ""

    def canonical(self) -> str:
        return canonical_sha256(self.model_dump(mode="json"))


class SixDimensionEvidence(ContractModel):
    impact: tuple[str, ...]
    exploitability: tuple[str, ...]
    reachability: tuple[str, ...]
    privilege_asset: tuple[str, ...]
    evidence_quality: tuple[str, ...]
    autonomy_persistence: tuple[str, ...]


class RootCauseCluster(ContractModel):
    cluster_id: str = Field(min_length=1)
    target_hash: Sha256
    cluster_key: ClusterKey
    member_finding_ids: tuple[str, ...] = Field(min_length=1)
    max_confidence: Confidence
    independent_engine_count: int = Field(ge=1)
    reachable_locations: tuple[str, ...]
    independent_reachable_count: int = Field(ge=0)
    taint_states: tuple[TaintState, ...]
    proven_mitigation_evidence: tuple[str, ...]
    origins: tuple[EvidenceOrigin, ...]
    six_dimension_evidence: SixDimensionEvidence
    algorithm_version: str = Field(min_length=1)
    algorithm_parameters: dict[str, JsonValue]
    calculation_trace: tuple[str, ...] = Field(min_length=1)
    attack_path_id: str = Field(min_length=1)


class EvidenceNode(ContractModel):
    node_id: str = Field(min_length=1)
    kind: GraphNodeKind
    location: str = Field(min_length=1)
    labels: tuple[TaintLabel, ...] = ()
    state: TaintState | None = None
    finding_ids: tuple[str, ...] = Field(min_length=1)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class EvidenceEdge(ContractModel):
    edge_id: str = Field(min_length=1)
    source_node_id: str = Field(min_length=1)
    destination_node_id: str = Field(min_length=1)
    kind: GraphEdgeKind
    rule_id: str | None = None
    proof_status: ProofStatus | None = None
    confidence: Confidence


class EvidenceGraph(ContractModel):
    target_hash: Sha256
    nodes: tuple[EvidenceNode, ...]
    edges: tuple[EvidenceEdge, ...]

    @model_validator(mode="after")
    def validate_edges(self) -> EvidenceGraph:
        node_ids = {node.node_id for node in self.nodes}
        if any(
            edge.source_node_id not in node_ids or edge.destination_node_id not in node_ids
            for edge in self.edges
        ):
            raise ValueError("evidence graph edges must reference existing nodes")
        return self


class AttackPath(ContractModel):
    attack_path_id: str = Field(min_length=1)
    cluster_id: str = Field(min_length=1)
    target_hash: Sha256
    ordered_node_ids: tuple[str, ...] = Field(min_length=1)
    member_finding_ids: tuple[str, ...] = Field(min_length=1)
    primary_finding_id: str = Field(min_length=1)
    reachable_locations: tuple[str, ...]
    labels: tuple[TaintLabel, ...]
    source_trust: SourceTrust
    state: TaintState
    confidence: Confidence
    complete: bool
    missing_elements: tuple[str, ...]
    explanation: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def unknown_is_not_safe(self) -> AttackPath:
        if self.state is TaintState.UNKNOWN and "UNKNOWN is not a safe conclusion" not in (
            self.explanation
        ):
            raise ValueError("UNKNOWN paths must explicitly remain unsafe/undetermined")
        return self


class DynamicObservation(ContractModel):
    observation_id: str = Field(min_length=1)
    target_type: TargetType
    target_hash: Sha256
    tool: str = Field(min_length=1)
    source_location: str = Field(min_length=1)
    sink_type: str = Field(min_length=1)
    sink_location: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    affected_asset: str = Field(min_length=1)
    external_target: str | None = None
    entry_location: str | None = None
    labels: tuple[TaintLabel, ...] = Field(min_length=1)
    source_trust: SourceTrust
    severity: Severity
    confidence: Confidence
    call_id: str = Field(min_length=1)
    parameter_summary: str = Field(min_length=1)
    return_summary: str | None = None
    process_diff: tuple[str, ...] = ()
    file_diff: tuple[str, ...] = ()
    network_diff: tuple[str, ...] = ()
    canary_evidence: tuple[str, ...] = ()
    oracle_status: OracleStatus
    source_available: bool
    treatment_rule_id: str | None = None
    treatment_bypassed: bool = False
    impact: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_bypass_and_oracle(self) -> DynamicObservation:
        if self.treatment_bypassed and not (
            self.treatment_rule_id and self.oracle_status is OracleStatus.CONFIRMED
        ):
            raise ValueError("treatment bypass requires a rule and confirmed Oracle")
        return self


class ToolSnapshot(ContractModel):
    tool: str = Field(min_length=1)
    description: str
    input_schema: dict[str, JsonValue]
    declared_side_effects: tuple[str, ...]
    captured_at: UtcDatetime
    session_id: str = Field(min_length=1)

    @property
    def fingerprint(self) -> str:
        return canonical_sha256(
            {
                "tool": self.tool,
                "description": self.description,
                "input_schema": self.input_schema,
                "declared_side_effects": self.declared_side_effects,
            }
        )


class DriftEvidence(ContractModel):
    drift_kinds: tuple[DriftKind, ...] = Field(min_length=1)
    before_fingerprint: Sha256
    after_fingerprint: Sha256
    authorized: bool
    trigger_session: str = Field(min_length=1)


class ClusterResult(ContractModel):
    target_hash: Sha256
    active_findings: tuple[Finding, ...]
    clusters: tuple[RootCauseCluster, ...]
    attack_paths: tuple[AttackPath, ...]
    evidence_graph: EvidenceGraph
    algorithm_version: str = Field(min_length=1)
    generated_at: datetime | None = None
