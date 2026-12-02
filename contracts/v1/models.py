"""Public version 1 data contracts."""

from __future__ import annotations

from pydantic import Field, field_validator, model_validator

from agentshield.agentguard.contracts.v1.base import (
    Confidence,
    ContractModel,
    JsonValue,
    NonNegativeFloat,
    NonNegativeInt,
    UtcDatetime,
)
from agentshield.agentguard.contracts.v1.enums import (
    AgentConnectionMode,
    AssetType,
    DecisionAction,
    DetectionLayer,
    FindingStatus,
    FindingVerification,
    ModelDecisionInfluence,
    PolicyStage,
    PolicyState,
    ReachabilityStatus,
    Severity,
    SourceTrust,
    TaintLabel,
)

_SHA256_PATTERN = r"^[0-9a-f]{64}$"
_SPECIAL_ACTIONS = {
    DecisionAction.REWRITE,
    DecisionAction.QUARANTINE,
    DecisionAction.KILL_SWITCH,
}


class AgentScope(ContractModel):
    """Explicitly scope a record to named agents or the whole deployment."""

    agent_ids: tuple[str, ...] = ()
    deployment_wide: bool = False

    @field_validator("agent_ids")
    @classmethod
    def normalize_agent_ids(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted(value))

    @model_validator(mode="after")
    def validate_scope(self) -> AgentScope:
        if any(not agent_id for agent_id in self.agent_ids):
            raise ValueError("agent_ids must not contain empty values")
        if len(set(self.agent_ids)) != len(self.agent_ids):
            raise ValueError("agent_ids must not contain duplicates")
        if self.deployment_wide == bool(self.agent_ids):
            raise ValueError("scope must select agent_ids or deployment_wide, but not both")
        return self


class AttributeSource(ContractModel):
    field: str = Field(min_length=1)
    source: str = Field(min_length=1)
    observed_at: UtcDatetime
    confidence: Confidence
    evidence_ref: str = Field(min_length=1)


class AgentRegistration(ContractModel):
    agent_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    framework: str | None = None
    model: str | None = None
    environment: str = Field(min_length=1)
    connection_modes: tuple[AgentConnectionMode, ...] = Field(min_length=1)
    labels: dict[str, str] = Field(default_factory=dict)
    enabled: bool = True
    registered_at: UtcDatetime

    @model_validator(mode="after")
    def validate_connection_modes(self) -> AgentRegistration:
        if len(set(self.connection_modes)) != len(self.connection_modes):
            raise ValueError("connection_modes must not contain duplicates")
        return self


class StackFrame(ContractModel):
    module: str = Field(min_length=1)
    function: str = Field(min_length=1)
    file: str = Field(min_length=1)
    line: int = Field(ge=1)


class Asset(ContractModel):
    asset_id: str = Field(min_length=1)
    asset_type: AssetType
    name: str = Field(min_length=1)
    scope: AgentScope
    version: str | None = None
    digest: str | None = None
    location: str = Field(min_length=1)
    runtime_status: str | None = None
    trace_refs: tuple[str, ...] = ()
    attribute_sources: tuple[AttributeSource, ...]
    confidence: Confidence
    first_seen: UtcDatetime
    last_seen: UtcDatetime
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_observation_window(self) -> Asset:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not be before first_seen")
        return self


class AssetRelation(ContractModel):
    relation_id: str = Field(min_length=1)
    source_asset_id: str = Field(min_length=1)
    relation_type: str = Field(min_length=1)
    target_asset_id: str = Field(min_length=1)
    scope: AgentScope
    evidence_refs: tuple[str, ...]
    confidence: Confidence
    observed_at: UtcDatetime
    attributes: dict[str, JsonValue] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_distinct_endpoints(self) -> AssetRelation:
        if self.source_asset_id == self.target_asset_id:
            raise ValueError("asset relation endpoints must be distinct")
        return self


class AgentSecurityEvent(ContractModel):
    event_id: str = Field(min_length=1)
    event_type: str = Field(min_length=1)
    ts: UtcDatetime
    trace_id: str = Field(min_length=1)
    span_id: str = Field(min_length=1)
    parent_span_id: str | None
    agent: dict[str, JsonValue]
    identity: dict[str, JsonValue]
    context: dict[str, JsonValue]
    source_trust: SourceTrust = SourceTrust.UNKNOWN
    skill: dict[str, JsonValue]
    tool: dict[str, JsonValue]
    stack: tuple[StackFrame, ...] = ()
    system_effect: dict[str, JsonValue]
    taint: tuple[TaintLabel, ...]
    decision: dict[str, JsonValue] | None
    component_session_id: str | None = Field(default=None, min_length=1)
    evidence_refs: tuple[str, ...]
    evidence_hash: str | None = Field(default=None, pattern=_SHA256_PATTERN)

    @model_validator(mode="after")
    def validate_v11_evidence_hash(self) -> AgentSecurityEvent:
        _, minor, _ = (int(part) for part in self.schema_version.split("."))
        if minor >= 1 and self.evidence_hash is None:
            raise ValueError("schema 1.1+ events require evidence_hash")
        if self.event_type == "component.session" and self.component_session_id is None:
            raise ValueError("component.session events require component_session_id")
        return self


class AgentEventEnvelope(ContractModel):
    agent_id: str = Field(min_length=1)
    connection_mode: AgentConnectionMode
    event: AgentSecurityEvent

    @model_validator(mode="after")
    def validate_agent_identity(self) -> AgentEventEnvelope:
        event_agent_id = self.event.agent.get("agent_id", self.event.agent.get("id"))
        if event_agent_id is not None and event_agent_id != self.agent_id:
            raise ValueError("event agent identity must match envelope agent_id")
        return self


class ComponentFingerprint(ContractModel):
    observation_id: str = Field(min_length=1)
    component_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    scope: AgentScope
    trace_id: str | None = Field(default=None, min_length=1)
    source: str = Field(min_length=1)
    confidence: Confidence
    observed_at: UtcDatetime
    evidence_refs: tuple[str, ...]


class ComponentTrafficObservation(ContractModel):
    observation_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    connection_mode: AgentConnectionMode
    component_id: str = Field(min_length=1)
    component_name: str = Field(min_length=1)
    ts: UtcDatetime
    trace_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    protocol: str = Field(default="http", min_length=1, max_length=32)
    method: str = Field(min_length=1, max_length=32)
    path: str = Field(min_length=1, max_length=4096)
    header_names: tuple[str, ...] = ()
    payload_excerpt: str = Field(default="", max_length=65536)
    evidence_refs: tuple[str, ...]

    @field_validator("protocol")
    @classmethod
    def normalize_protocol(cls, value: str) -> str:
        return value.casefold()

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        return value.upper()

    @field_validator("header_names")
    @classmethod
    def normalize_header_names(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(sorted({item.casefold() for item in value}))


class ComponentDetection(ContractModel):
    detection_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    component_id: str = Field(min_length=1)
    scope: AgentScope
    layer: DetectionLayer
    severity: Severity
    confidence: Confidence
    reason: str = Field(min_length=1)
    trace_id: str | None = None
    event_id: str | None = None
    evidence_refs: tuple[str, ...]
    detected_at: UtcDatetime


class Signal(ContractModel):
    signal_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    detector_id: str = Field(min_length=1)
    rule_version: str | None = Field(default=None, min_length=1)
    model_version: str | None = Field(default=None, min_length=1)
    model_usage_refs: tuple[str, ...] = ()
    severity: Severity
    confidence: Confidence
    recommended_action: DecisionAction
    reason_code: str = Field(min_length=1)
    evidence_refs: tuple[str, ...]
    latency_ms: NonNegativeFloat
    created_at: UtcDatetime


class Decision(ContractModel):
    decision_id: str = Field(min_length=1)
    agent_id: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    event_id: str = Field(min_length=1)
    action: DecisionAction
    signals: tuple[Signal, ...]
    policy_version: str = Field(min_length=1)
    policy_signature: str | None = Field(default=None, min_length=1)
    model_versions: tuple[str, ...] = ()
    model_usage_refs: tuple[str, ...] = ()
    authorization_refs: tuple[str, ...] = ()
    enforcement_point: str = Field(min_length=1)
    reason_codes: tuple[str, ...]
    latency_ms: NonNegativeFloat
    created_at: UtcDatetime

    @model_validator(mode="after")
    def validate_signal_scope(self) -> Decision:
        expected = (self.agent_id, self.trace_id, self.event_id)
        if any(
            (signal.agent_id, signal.trace_id, signal.event_id) != expected
            for signal in self.signals
        ):
            raise ValueError("decision signals must match its agent, trace, and event")
        signal_usage_refs = {
            usage_ref for signal in self.signals for usage_ref in signal.model_usage_refs
        }
        if not signal_usage_refs.issubset(self.model_usage_refs):
            raise ValueError("decision must preserve all signal model usage references")
        if self.action in _SPECIAL_ACTIONS and not (
            self.policy_signature and self.authorization_refs
        ):
            raise ValueError("special decision actions require dedicated authorization")
        return self


class Finding(ContractModel):
    finding_id: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    scope: AgentScope
    severity: Severity
    confidence: Confidence
    title: str | None = Field(default=None, min_length=1)
    description: str | None = Field(default=None, min_length=1)
    locations: tuple[str, ...] = ()
    impact: str | None = Field(default=None, min_length=1)
    rule_version: str | None = Field(default=None, min_length=1)
    affected_asset_ids: tuple[str, ...]
    component_fingerprint_refs: tuple[str, ...] = ()
    affected_version_range: str | None = Field(default=None, min_length=1)
    reachability: ReachabilityStatus = ReachabilityStatus.UNKNOWN
    verification: FindingVerification = FindingVerification.INCONCLUSIVE
    trace_refs: tuple[str, ...] = ()
    attack_path: tuple[str, ...]
    evidence_refs: tuple[str, ...]
    disposition: DecisionAction
    remediation: str = Field(min_length=1)
    status: FindingStatus
    first_seen: UtcDatetime
    last_seen: UtcDatetime

    @model_validator(mode="after")
    def validate_observation_window(self) -> Finding:
        if self.last_seen < self.first_seen:
            raise ValueError("last_seen must not be before first_seen")
        return self


class PolicyTestCase(ContractModel):
    name: str = Field(min_length=1)
    input: dict[str, JsonValue]
    expected_action: DecisionAction


class Policy(ContractModel):
    policy_id: str = Field(min_length=1)
    version: str = Field(min_length=1)
    scope: AgentScope
    stage: PolicyStage
    match: dict[str, JsonValue]
    condition: dict[str, JsonValue]
    action: DecisionAction
    severity: Severity
    reason: str = Field(min_length=1)
    evidence: tuple[str, ...]
    tests: tuple[PolicyTestCase, ...]
    owner: str = Field(min_length=1)
    state: PolicyState = PolicyState.DRAFT
    signature: str | None = Field(default=None, min_length=1)
    authorization_refs: tuple[str, ...] = ()
    rollback_version: str | None = Field(default=None, min_length=1)
    expires_at: UtcDatetime | None = None


class Evidence(ContractModel):
    evidence_id: str = Field(min_length=1)
    scope: AgentScope
    content_sha256: str = Field(pattern=_SHA256_PATTERN)
    uri: str = Field(min_length=1)
    size_bytes: NonNegativeInt
    media_type: str = Field(min_length=1)
    access_level: str = Field(min_length=1)
    encryption: dict[str, JsonValue]
    created_at: UtcDatetime


class ModelUsage(ContractModel):
    usage_id: str = Field(min_length=1)
    job_id: str | None = Field(default=None, min_length=1)
    trace_id: str | None = Field(default=None, min_length=1)
    purpose: str = Field(min_length=1)
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    model_version: str | None = Field(default=None, min_length=1)
    input_tokens: NonNegativeInt | None = None
    output_tokens: NonNegativeInt | None = None
    cached_tokens: NonNegativeInt | None = None
    reasoning_tokens: NonNegativeInt | None = None
    tokens_estimated: bool
    latency_ms: NonNegativeFloat
    retries: NonNegativeInt
    timed_out: bool
    prompt_hash: str | None = Field(default=None, pattern=_SHA256_PATTERN)
    response_hash: str | None = Field(default=None, pattern=_SHA256_PATTERN)
    retrieved_document_ids: tuple[str, ...]
    decision_influence: ModelDecisionInfluence
    estimated_cost: NonNegativeFloat | None = None
    created_at: UtcDatetime

    @model_validator(mode="after")
    def validate_scope(self) -> ModelUsage:
        if self.job_id is None and self.trace_id is None:
            raise ValueError("model usage must reference a job_id or trace_id")
        return self
