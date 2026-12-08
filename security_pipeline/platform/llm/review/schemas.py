"""Strict detection-review request, result, status, and audit contracts."""

from __future__ import annotations

from enum import StrEnum

from pydantic import ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1.base import Confidence, ContractModel, JsonValue


class LlmReviewVerdict(StrEnum):
    CONFIRMED = "CONFIRMED"
    DENIED = "DENIED"
    INCONCLUSIVE = "INCONCLUSIVE"
    UNAVAILABLE = "UNAVAILABLE"


class LlmReviewStatus(StrEnum):
    DISABLED = "DISABLED"
    NOT_CONFIGURED = "NOT_CONFIGURED"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class SupplyChainSemanticVerdict(StrEnum):
    CONSISTENT = "CONSISTENT"
    SUSPICIOUS = "SUSPICIOUS"
    MALICIOUS = "MALICIOUS"
    UNSUPPORTED = "UNSUPPORTED"


class SupplyChainIntentDeviation(StrEnum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    UNKNOWN = "UNKNOWN"


class SupplyChainReachability(StrEnum):
    STATIC_REACHABLE = "STATIC_REACHABLE"
    POTENTIAL = "POTENTIAL"
    UNREACHABLE = "UNREACHABLE"
    UNKNOWN = "UNKNOWN"


class ReviewRepositoryFile(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    relative_path: str = Field(min_length=1)
    role: str = Field(min_length=1)
    language: str = Field(min_length=1)
    reachability: str = Field(min_length=1)
    auto_triggered: bool
    risk_rule_ids: tuple[str, ...] = ()


class ReviewSourceSlice(ContractModel):
    """Bounded source text selected from scanner-owned locations."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    relative_path: str = Field(min_length=1)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    content: str = Field(min_length=1, max_length=2_000)
    reason_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_line_range(self) -> ReviewSourceSlice:
        if self.end_line < self.start_line:
            raise ValueError("source slice end_line must not precede start_line")
        return self


class ReviewDependencyInput(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    coordinate: str = Field(min_length=1)
    ecosystem: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version_spec: str | None = None
    resolved_version: str | None = None
    source_file: str = Field(min_length=1)
    source_line: int | None = Field(default=None, ge=1)
    requested_source: str | None = None
    registry_url: str | None = None
    integrity: str | None = None
    scope: str = Field(min_length=1)
    direct: bool


class ReviewCapabilityInput(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    capability: str = Field(min_length=1)
    relative_path: str = Field(min_length=1)
    line: int = Field(ge=1)
    handler_symbol: str | None = None


class ReviewMcpObjectInput(ContractModel):
    """Scanner-resolved MCP contract supplied as untrusted review evidence."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    kind: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    handler_symbol: str | None = None
    server_symbol: str | None = None
    relative_path: str = Field(min_length=1)
    line: int = Field(ge=1)
    parameters: tuple[str, ...] = ()
    input_schema: dict[str, JsonValue] = Field(default_factory=dict)
    output_schema: dict[str, JsonValue] | None = None
    annotations: dict[str, JsonValue] = Field(default_factory=dict)
    defaults: dict[str, JsonValue] = Field(default_factory=dict)
    declared_side_effects: tuple[str, ...] = ()
    observed_capabilities: tuple[str, ...] = ()
    resolution_status: str = Field(min_length=1)


class ReviewMcpServerConfigurationInput(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    server_name: str = Field(min_length=1)
    command: str | None = None
    args: tuple[str, ...] = ()
    url: str | None = None
    source_file: str = Field(min_length=1)
    inferred_transport: str = Field(min_length=1)


class ReviewMcpEntryPointInput(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    entry_id: str = Field(min_length=1)
    relative_path: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    command: str | None = None
    auto_triggered: bool = False


class ReviewSupplyChainNode(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    node_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    identity: str = Field(min_length=1)
    source_file: str | None = None
    source_line: int | None = Field(default=None, ge=1)
    attributes: dict[str, JsonValue] = Field(default_factory=dict)


class ReviewSupplyChainEdge(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    edge_id: str = Field(min_length=1)
    source_node_id: str = Field(min_length=1)
    destination_node_id: str = Field(min_length=1)
    kind: str = Field(min_length=1)
    evidence_location: str = Field(min_length=1)
    confidence: float = Field(ge=0.0, le=1.0)


class SupplyChainReviewContext(ContractModel):
    """Bounded, read-only repository view supplied to semantic review."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    target_type: str = Field(default="skill", pattern=r"^(skill|mcp_source)$")
    skill_name: str
    skill_description: str
    skill_instructions: tuple[str, ...]
    declared_permissions: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    frameworks: tuple[str, ...] = ()
    unresolved_analysis: tuple[str, ...] = ()
    mcp_objects: tuple[ReviewMcpObjectInput, ...] = ()
    mcp_server_configurations: tuple[ReviewMcpServerConfigurationInput, ...] = ()
    mcp_entry_points: tuple[ReviewMcpEntryPointInput, ...] = ()
    repository_files: tuple[ReviewRepositoryFile, ...]
    source_slices: tuple[ReviewSourceSlice, ...] = ()
    dependencies: tuple[ReviewDependencyInput, ...]
    capability_observations: tuple[ReviewCapabilityInput, ...]
    supply_chain_nodes: tuple[ReviewSupplyChainNode, ...]
    supply_chain_edges: tuple[ReviewSupplyChainEdge, ...]
    graph_truncated: bool = False


class DependencyRoleAssessment(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    coordinate: str = Field(min_length=1)
    role: str = Field(min_length=1)
    necessary_for_declared_intent: bool | None = None
    reason: str = Field(min_length=1)


class SupplyChainSemanticAssessment(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    declared_intent: str = Field(min_length=1)
    expected_behavior: tuple[str, ...]
    observed_behavior: tuple[str, ...]
    dependency_roles: tuple[DependencyRoleAssessment, ...]
    intent_deviation: SupplyChainIntentDeviation
    reachability: SupplyChainReachability
    attack_chain_node_ids: tuple[str, ...] = ()
    attack_chain_edge_ids: tuple[str, ...] = ()
    risk_categories: tuple[str, ...] = ()
    verdict: SupplyChainSemanticVerdict
    reason: str = Field(min_length=1)


class ReviewFindingInput(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1)
    subject_kind: str = Field(
        pattern=(
            r"^(SKILL_INTENT|MCP_INTENT|MCP_SERVER_INTENT|FINDING|"
            r"ROOT_CAUSE_CLUSTER|INSTRUCTION_FLOW)$"
        )
    )
    member_finding_ids: tuple[str, ...] = ()
    severity: str = Field(pattern=r"^(INFO|LOW|MEDIUM|HIGH|CRITICAL)$")
    rule_id: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    redacted_evidence: tuple[str, ...]
    path_kind: str | None = None
    proof_level: str | None = None
    reachability: str
    analysis_status: str
    independent_engine_count: int = Field(ge=1)
    segment_roles: tuple[str, ...] = ()
    execution_proven: bool = False
    evidence_tier: str = Field(default="FORMAL", pattern=r"^(FORMAL|CANDIDATE|ATTENTION)$")
    complete_attack_chain: bool = False
    affected_asset: str | None = None
    external_target: str | None = None
    impact: str | None = None
    source_symbols: tuple[str, ...] = ()
    attack_path: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    counter_evidence: tuple[str, ...] = ()


class LlmDetectionReview(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    finding_id: str = Field(min_length=1)
    verdict: LlmReviewVerdict
    probability: Confidence
    reason: str = Field(min_length=1)
    supporting_evidence_refs: tuple[str, ...] = ()
    contradicting_evidence_refs: tuple[str, ...] = ()
    model: str = Field(min_length=1)
    prompt_version: str = Field(min_length=1)
    supply_chain_assessment: SupplyChainSemanticAssessment | None = None


class LlmDetectionReviewBatch(ContractModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    status: LlmReviewStatus
    reviews: tuple[LlmDetectionReview, ...]
    model: str | None = None
    prompt_version: str = Field(min_length=1)
    latency_ms: float = Field(ge=0.0)
    request_hash: str | None = None
    output_hash: str | None = None
    call_count: int = Field(ge=0)
    eligible_subject_count: int = Field(default=0, ge=0)
    reviewed_subject_count: int = Field(default=0, ge=0)
    failed_subject_count: int = Field(default=0, ge=0)
    skipped_subject_count: int = Field(default=0, ge=0)
    coverage_ratio: float = Field(default=0.0, ge=0.0, le=1.0)
    degraded: bool = False
    degradation_reason: str | None = None
    audit: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_state(self) -> LlmDetectionReviewBatch:
        if self.status in {LlmReviewStatus.DISABLED, LlmReviewStatus.NOT_CONFIGURED} and (
            self.reviews or self.call_count
        ):
            raise ValueError("inactive reviewer cannot contain calls or reviews")
        if self.degraded and not self.degradation_reason:
            raise ValueError("degraded review requires a reason")
        ids = [item.finding_id for item in self.reviews]
        if len(ids) != len(set(ids)):
            raise ValueError("review batch cannot duplicate Finding IDs")
        return self
