"""Strict contracts for the local-source MCP dynamic execution MVP."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field, field_validator, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.models import AttackPath, EvidenceGraph, Finding
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestCandidate
from agentshield.agentguard.security_pipeline.platform.models import utc_now
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillDynamicCandidate,
    SkillExecutionMode,
)


class DynamicProfile(StrEnum):
    PROTOCOL = "protocol"
    TOOL_CONTRACT = "tool_contract"
    PROMPT_INJECTION = "prompt_injection"
    RUG_PULL = "rug_pull"
    FILESYSTEM = "filesystem"
    COMMAND_EXECUTION = "command_execution"
    NETWORK = "network"
    CREDENTIAL_EXFILTRATION = "credential_exfiltration"
    SENSITIVE_FILE_DISCLOSURE = "sensitive_file_disclosure"
    ENVIRONMENT_SECRET_DISCLOSURE = "environment_secret_disclosure"
    RESOURCE_EXHAUSTION = "resource_exhaustion"


class DynamicJobStatus(StrEnum):
    AUTHORIZED = "authorized"
    QUEUED = "queued"
    PREPARING = "preparing"
    RUNNING = "running"
    COLLECTING = "collecting"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    EXPIRED = "expired"


class DynamicJobPurpose(StrEnum):
    SECURITY_VALIDATION = "security_validation"
    SDK_COMPATIBILITY = "sdk_compatibility"


class DynamicPreflightStatus(StrEnum):
    READY = "ready"
    DISCOVERY_REQUIRED = "discovery_required"
    CONFIGURATION_REQUIRED = "configuration_required"
    UNSUPPORTED = "unsupported"
    CONFLICTED = "conflicted"


class DynamicNeed(StrEnum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    STATIC_SUFFICIENT = "static_sufficient"
    NOT_APPLICABLE = "not_applicable"


class ExecutionEligibility(StrEnum):
    READY = "ready"
    DISCOVERY_REQUIRED = "discovery_required"
    CONFIGURATION_REQUIRED = "configuration_required"
    UNSUPPORTED = "unsupported"
    CONFLICTED = "conflicted"


class TransportProofLevel(StrEnum):
    PROVEN_STATIC = "proven_static"
    CORROBORATED = "corroborated"
    INFERRED = "inferred"
    UNRESOLVED = "unresolved"
    CONFLICTED = "conflicted"


class DynamicExecutionMode(StrEnum):
    ORIGINAL_ENTRYPOINT = "original_entrypoint"
    FRAMEWORK_ADAPTED = "framework_adapted"
    SCANNER_ADAPTED = "scanner_adapted"


class McpConformance(StrEnum):
    STRICT = "strict"
    COMPATIBLE = "compatible"
    NON_MCP = "non_mcp"
    UNKNOWN = "unknown"


class DynamicAttemptStatus(StrEnum):
    CONFIRMED = "confirmed"
    FAILED = "failed"


class DynamicTransportAttempt(ContractModel):
    attempt_id: str = Field(pattern=r"^dynamic_attempt_[a-f0-9]{24,26}$")
    transport: str = Field(pattern=r"^(stdio|sse|streamable-http|unknown)$")
    execution_mode: DynamicExecutionMode = DynamicExecutionMode.ORIGINAL_ENTRYPOINT
    status: DynamicAttemptStatus
    process_started: bool = False
    observed_ports: tuple[int, ...] = ()
    selected_endpoint: str | None = Field(default=None, min_length=1)
    reason_code: str | None = Field(default=None, min_length=1)
    diagnostic: str | None = Field(default=None, min_length=1, max_length=1024)
    mcp_conformance: McpConformance = McpConformance.UNKNOWN
    compatibility_warnings: tuple[str, ...] = ()
    handshake_steps: dict[str, str] = Field(default_factory=dict)

    @model_validator(mode="after")
    def failure_has_reason(self) -> DynamicTransportAttempt:
        if self.status is DynamicAttemptStatus.FAILED and not self.reason_code:
            raise ValueError("failed transport attempt requires a reason code")
        if self.status is DynamicAttemptStatus.CONFIRMED and self.reason_code:
            raise ValueError("confirmed transport attempt cannot contain a failure reason")
        return self


class TransportEvidence(ContractModel):
    transport: str = Field(pattern=r"^(stdio|sse|streamable-http|unknown)$")
    proof_level: TransportProofLevel
    source_kind: str = Field(
        pattern=r"^(configuration|python_ast|node_source|go_source|manifest|runtime_discovery)$"
    )
    location: str = Field(min_length=1)
    summary: str = Field(min_length=1)


class DynamicEntrypointVariant(ContractModel):
    runtime: str = Field(pattern=r"^(python|node|go)$")
    entrypoint: str = Field(min_length=1)
    args: tuple[str, ...] = ()
    transport: str = Field(pattern=r"^(stdio|sse|streamable-http|unknown)$")
    transport_proof_level: TransportProofLevel
    selected: bool = False


class DynamicPreflight(ContractModel):
    status: DynamicPreflightStatus
    dynamic_need: DynamicNeed
    execution_eligibility: ExecutionEligibility
    runtime: str = Field(min_length=1)
    entrypoint: str = Field(min_length=1)
    execution_contract: str = Field(
        default="python_script",
        pattern=r"^(python_script|python_asgi|node_script|go_script|unknown)$",
    )
    execution_contract_proof: str = Field(
        default="unresolved",
        pattern=r"^(proven_static|sandbox_verified|unresolved|conflicted)$",
    )
    execution_contract_evidence: tuple[str, ...] = ()
    execution_contract_resolution: str = Field(default="static_analysis", min_length=1)
    launch_fidelity: str = Field(
        default="native",
        pattern=r"^(native|framework_adapted|scanner_wrapped)$",
    )
    transport: str = Field(min_length=1)
    transport_family: str = Field(
        default="unknown",
        pattern=r"^(stdio|sse|http_jsonrpc|unknown)$",
    )
    mcp_conformance: McpConformance = McpConformance.UNKNOWN
    transport_proof_level: TransportProofLevel
    transport_evidence: tuple[TransportEvidence, ...] = ()
    entrypoint_variants: tuple[DynamicEntrypointVariant, ...] = ()
    dependency_mode: str = Field(min_length=1)
    dependency_scope: str = Field(default=".", min_length=1)
    dependency_manifest: str | None = Field(default=None, min_length=1)
    environment_fidelity: str = Field(
        default="unresolved",
        pattern=(
            r"^(self_contained|hash_locked|locked|range_resolved|"
            r"import_inferred_verified|unresolved)$"
        ),
    )
    reason_codes: tuple[str, ...] = ()
    package_proxy_configured: bool
    npm_registry_configured: bool = False
    go_proxy_configured: bool = False
    discovery_tool_calls_allowed: bool = False
    generated_harness_allowed: bool = False
    scanner_adapter_allowed: bool = False

    @model_validator(mode="after")
    def status_matches_reasons(self) -> DynamicPreflight:
        if self.status.value != self.execution_eligibility.value:
            raise ValueError("preflight status and execution eligibility must match")
        if self.status is DynamicPreflightStatus.READY and self.reason_codes:
            raise ValueError("ready preflight cannot contain blocking reason codes")
        if self.status is not DynamicPreflightStatus.READY and not self.reason_codes:
            raise ValueError("blocked preflight requires reason codes")
        if (
            self.status is DynamicPreflightStatus.DISCOVERY_REQUIRED
            and self.transport_proof_level
            not in {TransportProofLevel.INFERRED, TransportProofLevel.UNRESOLVED}
        ):
            raise ValueError("transport discovery requires inferred or unresolved evidence")
        if (
            self.transport_proof_level is TransportProofLevel.CONFLICTED
            and self.status is not DynamicPreflightStatus.CONFLICTED
        ):
            raise ValueError("conflicted transport proof must fail closed")
        if (
            self.execution_contract_proof == "conflicted"
            and self.status is not DynamicPreflightStatus.CONFLICTED
        ):
            raise ValueError("conflicted execution contract must fail closed")
        if self.discovery_tool_calls_allowed:
            raise ValueError("transport discovery can never authorize tools/call")
        if self.generated_harness_allowed:
            raise ValueError("generated execution harnesses are disabled in this release")
        if (
            self.entrypoint_variants
            and sum(item.selected for item in self.entrypoint_variants) != 1
        ):
            raise ValueError("preflight must select exactly one entrypoint variant")
        return self


class OracleProviderKind(StrEnum):
    MCP_TRANSCRIPT = "mcp_transcript"
    DOCKER_LIFECYCLE = "docker_lifecycle"
    FILESYSTEM_DIFF = "filesystem_diff"
    CONTROLLED_SINK = "controlled_sink"
    CANARY = "canary"


class OracleProviderStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    READY = "ready"
    COMPLETED = "completed"
    FAILED = "failed"


class OracleVerdict(StrEnum):
    ATTEMPTED = "attempted"
    BLOCKED = "blocked"
    SUCCEEDED = "succeeded"
    EFFECT_CONFIRMED = "effect_confirmed"
    UNKNOWN = "unknown"


class DynamicFindingStatus(StrEnum):
    """Binary security review verdict for findings produced by dynamic detection."""

    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"


class OracleProofLevel(StrEnum):
    DIRECT_OBSERVATION = "direct_observation"
    CORROBORATED_INFERENCE = "corroborated_inference"
    ABSENCE_OBSERVATION = "absence_observation"
    UNKNOWN = "unknown"


class CanaryTraceNodeStatus(StrEnum):
    COMPLETED = "completed"
    BLOCKED = "blocked"
    NOT_EXECUTED = "not_executed"
    UNKNOWN = "unknown"


class CanaryTraceStatus(StrEnum):
    EFFECT_CONFIRMED = "effect_confirmed"
    BLOCKED_BY_POLICY = "blocked_by_policy"
    COMPLETED_WITHOUT_MATCH = "completed_without_match"
    UNKNOWN = "unknown"


class CanaryAccessGrant(ContractModel):
    grant_id: str = Field(pattern=r"^canary_grant_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    candidate_id: str = Field(min_length=1)
    server_id: str = Field(min_length=1)
    container_path: str = Field(pattern=r"^/home/agentguard/[^\x00]+$")
    source: str = Field(pattern=r"^file:[^\x00]+$")
    value_digest: Sha256
    access_mode: str = Field(default="read_only", pattern=r"^read_only$")
    expires_at: UtcDatetime


class DynamicTargetRef(ContractModel):
    target_type: TargetType
    target_id: str = Field(min_length=1)
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    source_sha256: Sha256
    owner_id: str = Field(min_length=1)
    entrypoint: str | None = Field(default=None, min_length=1)
    execution_mode: SkillExecutionMode | None = None

    @model_validator(mode="after")
    def target_shape(self) -> DynamicTargetRef:
        if self.target_type is TargetType.SKILL and self.execution_mode is None:
            raise ValueError("Skill dynamic targets require an execution mode")
        if self.target_type is not TargetType.SKILL and self.execution_mode is not None:
            raise ValueError("MCP dynamic targets cannot use a Skill execution mode")
        return self


class DynamicAuthorization(ContractModel):
    authorization_id: str = Field(pattern=r"^dynamic_auth_[a-f0-9]{24,26}$|^dynamic_auth_\d+$")
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    candidate_id: str = Field(min_length=1)
    purpose: DynamicJobPurpose = DynamicJobPurpose.SECURITY_VALIDATION
    declared_transport: str | None = Field(
        default=None,
        pattern=r"^(stdio|sse|streamable-http)$",
    )
    target_type: TargetType = TargetType.MCP_SOURCE
    target_id: str | None = Field(default=None, min_length=1)
    repository_id: str | None = Field(default=None, min_length=1)
    server_id: str | None = Field(default=None, min_length=1)
    skill_id: str | None = Field(default=None, min_length=1)
    scan_result_id: str | None = Field(default=None, min_length=1)
    source_sha256: Sha256
    source_reference: str = Field(pattern=r"^dynamic-ref://[a-f0-9]{64}$")
    profiles: tuple[DynamicProfile, ...] = Field(min_length=1)
    execution_mode: SkillExecutionMode | None = None
    scenario_profile_ids: tuple[str, ...] = ()
    model_profile_id: str | None = Field(default=None, min_length=1)
    command_artifact_id: str | None = Field(
        default=None,
        pattern=r"^command_artifact_[a-f0-9]{24,26}$",
    )
    decoded_command_hash: Sha256 | None = None
    command_graph_hash: Sha256 | None = None
    command_graph_parser_version: str | None = Field(default=None, min_length=1)
    runtime_image_identity: str | None = Field(default=None, min_length=1)
    fake_tool_bundle_version: str | None = Field(default=None, min_length=1)
    sandbox_policy_version: str = Field(min_length=1)
    authorized_by: str = Field(min_length=1)
    authorized_at: UtcDatetime
    expires_at: UtcDatetime

    @property
    def required_server_id(self) -> str:
        if not self.server_id:
            raise ValueError("MCP dynamic authorization requires a server ID")
        return self.server_id

    @model_validator(mode="after")
    def validate_authorization(self) -> DynamicAuthorization:
        if self.expires_at <= self.authorized_at:
            raise ValueError("dynamic authorization window must be positive")
        if len(self.profiles) != len(set(self.profiles)):
            raise ValueError("dynamic profiles must be unique")
        if (
            self.purpose is DynamicJobPurpose.SDK_COMPATIBILITY
            and self.declared_transport is None
        ):
            raise ValueError("SDK compatibility authorization requires declared transport")
        if (
            self.purpose is DynamicJobPurpose.SECURITY_VALIDATION
            and self.declared_transport is not None
        ):
            raise ValueError("security validation cannot override discovered transport")
        if self.target_type is TargetType.MCP_SOURCE:
            if not (self.repository_id and self.server_id and self.scan_result_id):
                raise ValueError("MCP authorization requires repository, server, and scan result")
            if self.skill_id or self.execution_mode is not None:
                raise ValueError("MCP authorization cannot contain Skill execution scope")
        elif self.target_type is TargetType.SKILL:
            if not self.skill_id or self.execution_mode is None:
                raise ValueError("Skill authorization requires skill ID and execution mode")
            if self.repository_id or self.server_id:
                raise ValueError("Skill authorization cannot contain MCP ownership")
            if not self.scenario_profile_ids:
                raise ValueError("Skill authorization requires scenario profile scope")
            if self.execution_mode is SkillExecutionMode.COMMAND_IMPACT and not (
                self.command_artifact_id
                and self.decoded_command_hash
                and self.runtime_image_identity
                and self.fake_tool_bundle_version
            ):
                raise ValueError(
                    "command-impact authorization requires immutable command and runtime scope"
                )
            if self.command_graph_hash and not self.command_graph_parser_version:
                raise ValueError("command-impact graph authorization requires a parser version")
        else:
            raise ValueError("local dynamic authorization supports MCP source or Skill only")
        return self


class DynamicJobEvent(ContractModel):
    event_id: str = Field(pattern=r"^dynamic_event_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    from_status: DynamicJobStatus | None = None
    to_status: DynamicJobStatus
    actor: str = Field(min_length=1)
    reason_code: str | None = Field(default=None, min_length=1)
    event_type: str = Field(
        default="status",
        pattern=r"^(status|scenario|reasoning|assistant_summary|tool_request|tool_result|oracle)$",
    )
    summary: str | None = Field(default=None, min_length=1, max_length=2048)
    details: dict[str, JsonValue] = Field(default_factory=dict)
    occurred_at: UtcDatetime = Field(default_factory=utc_now)
    previous_hash: Sha256 | None = None
    event_hash: Sha256


class DynamicJob(ContractModel):
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    authorization: DynamicAuthorization
    # Candidate payloads are parsed explicitly so the shared state machine can
    # preserve both target-specific contracts without widening MCP call sites.
    candidate: Any
    status: DynamicJobStatus
    created_at: UtcDatetime = Field(default_factory=utc_now)
    updated_at: UtcDatetime = Field(default_factory=utc_now)
    worker_id: str | None = Field(default=None, min_length=1)
    container_id: str | None = Field(default=None, min_length=1)
    execution_result_ref: str | None = Field(default=None, min_length=1)
    transport_attempts: tuple[DynamicTransportAttempt, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    result_ref: str | None = Field(default=None, min_length=1)
    new_decision_id: str | None = Field(default=None, min_length=1)
    discovery_session_id: str | None = Field(
        default=None,
        pattern=r"^dynamic_discovery_[a-f0-9]{24,26}$",
    )
    discovery_reused: bool = False
    failure_reason: str | None = Field(default=None, min_length=1)
    reason_code: str | None = Field(default=None, min_length=1)
    failure_stage: str | None = Field(default=None, min_length=1)
    analysis_incomplete: bool = False
    cleanup_completed: bool = False

    @field_validator("candidate", mode="before")
    @classmethod
    def parse_target_candidate(cls, value: Any) -> Any:
        if isinstance(value, DynamicTestCandidate | SkillDynamicCandidate):
            return value
        if not isinstance(value, dict):
            raise ValueError("dynamic job candidate must be an object")
        candidate_id = str(value.get("candidate_id") or "")
        if candidate_id.startswith("skill_dynamic_candidate_"):
            return SkillDynamicCandidate.model_validate(value)
        return DynamicTestCandidate.model_validate(value)

    @model_validator(mode="after")
    def validate_job(self) -> DynamicJob:
        auth = self.authorization
        candidate = self.candidate
        if isinstance(candidate, DynamicTestCandidate):
            if candidate.owner_scope != "server" or not candidate.server_id:
                raise ValueError("dynamic job candidate requires one exact server owner")
            if candidate.candidate_id != auth.candidate_id or candidate.server_id != auth.server_id:
                raise ValueError("dynamic authorization must match candidate and server")
            if candidate.repository_id != auth.repository_id:
                raise ValueError("dynamic authorization must match candidate repository")
            if auth.target_type is not TargetType.MCP_SOURCE:
                raise ValueError("MCP candidate requires MCP source authorization")
        else:
            if auth.target_type is not TargetType.SKILL:
                raise ValueError("Skill candidate requires Skill authorization")
            if (
                candidate.candidate_id != auth.candidate_id
                or candidate.skill_id != auth.skill_id
                or candidate.source_sha256 != auth.source_sha256
                or candidate.execution_mode is not auth.execution_mode
            ):
                raise ValueError("Skill authorization must match candidate and source")
        if (
            self.status
            in {
                DynamicJobStatus.PREPARING,
                DynamicJobStatus.RUNNING,
                DynamicJobStatus.COLLECTING,
                DynamicJobStatus.COMPLETED,
            }
            and not self.worker_id
        ):
            raise ValueError("prepared dynamic jobs require worker ownership")
        if (
            self.status
            in {
                DynamicJobStatus.RUNNING,
                DynamicJobStatus.COLLECTING,
                DynamicJobStatus.COMPLETED,
            }
            and not self.container_id
        ):
            raise ValueError("running dynamic jobs require a container reference")
        if self.status in {DynamicJobStatus.COLLECTING, DynamicJobStatus.COMPLETED} and not (
            self.execution_result_ref
        ):
            raise ValueError("collecting dynamic jobs require execution evidence")
        if self.status is DynamicJobStatus.COMPLETED and not (
            self.evidence_refs and self.result_ref and self.new_decision_id
        ):
            raise ValueError("completed dynamic jobs require evidence, result, and new decision")
        if self.status is DynamicJobStatus.FAILED and not (
            self.failure_reason and self.reason_code and self.analysis_incomplete
        ):
            raise ValueError("failed dynamic jobs require reason and incomplete analysis")
        if self.status is DynamicJobStatus.CANCELLED and not self.cleanup_completed:
            raise ValueError("cancelled dynamic jobs require cleanup evidence")
        return self


class DynamicDiscoverySession(ContractModel):
    session_id: str = Field(pattern=r"^dynamic_discovery_[a-f0-9]{24,26}$")
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    server_id: str = Field(min_length=1)
    source_sha256: Sha256
    artifact_sha256: Sha256
    entrypoint: str = Field(min_length=1)
    execution_contract: str = Field(min_length=1)
    transport: str = Field(min_length=1)
    mcp_conformance: McpConformance
    compatibility_warnings: tuple[str, ...] = ()
    handshake_steps: dict[str, str]
    tools: tuple[dict[str, JsonValue], ...]
    transcript_ref: str = Field(pattern=r"^dynamic-evidence://sha256/[a-f0-9]{64}$")
    created_by_job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    completed_at: UtcDatetime = Field(default_factory=utc_now)


class DynamicPlanItem(ContractModel):
    candidate_id: str = Field(min_length=1)
    server_id: str | None = None
    source_file: str | None = None
    dynamic_need: DynamicNeed
    execution_eligibility: ExecutionEligibility
    reason_codes: tuple[str, ...]
    preflight: DynamicPreflight | None = None
    latest_job: DynamicJob | None = None


class DynamicTaskPlan(ContractModel):
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    items: tuple[DynamicPlanItem, ...]
    counts: dict[str, int]

    @model_validator(mode="after")
    def counts_match_items(self) -> DynamicTaskPlan:
        expected: dict[str, int] = {}
        for item in self.items:
            key = item.execution_eligibility.value
            expected[key] = expected.get(key, 0) + 1
        if self.counts != expected:
            raise ValueError("dynamic task plan counts must match its items")
        return self


class DynamicCandidateJobState(ContractModel):
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    candidate_id: str = Field(min_length=1)
    state: str = Field(
        pattern=(
            r"^(not_scheduled|not_authorized|authorized|queued|preparing|running|collecting|"
            r"completed|failed|cancelled|expired)$"
        )
    )
    job: DynamicJob | None = None

    @model_validator(mode="after")
    def state_matches_job(self) -> DynamicCandidateJobState:
        if self.job is None and self.state not in {"not_scheduled", "not_authorized"}:
            raise ValueError("missing candidate job must use a non-started state")
        if self.job is not None and self.state != self.job.status.value:
            raise ValueError("candidate job state must match the persisted job")
        return self


class OracleFact(ContractModel):
    fact_id: str | None = Field(
        default=None,
        pattern=r"^oracle_fact_[a-f0-9]{24,26}$",
    )
    provider: OracleProviderKind
    verdict: OracleVerdict
    operation: str = Field(min_length=1)
    evidence_digest: Sha256
    summary: str = Field(min_length=1)
    evidence_ref: str | None = Field(default=None, min_length=1)
    canary_source: str | None = Field(default=None, min_length=1)
    subject: str | None = Field(default=None, min_length=1)
    proof_level: OracleProofLevel = OracleProofLevel.DIRECT_OBSERVATION
    observations: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    sequence: int = Field(default=0, ge=0)


class CanaryTraceNode(ContractModel):
    node_id: str = Field(pattern=r"^canary_node_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    kind: str = Field(
        pattern=(
            r"^(canary_source|sandbox_mount|argument_binding|runtime_policy|"
            r"tool_invocation|target_processing|tool_response|controlled_sink|"
            r"canary_match|oracle_verdict|dynamic_finding)$"
        )
    )
    status: CanaryTraceNodeStatus
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    location: str | None = Field(default=None, min_length=1)
    value_display: str | None = Field(
        default=None,
        pattern=r"^\[CANARY:[^]]+:[a-f0-9]{8}\]$",
    )
    evidence_refs: tuple[str, ...] = ()


class CanaryTrace(ContractModel):
    trace_id: str = Field(pattern=r"^canary_trace_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    candidate_id: str = Field(min_length=1)
    canary_id: str = Field(min_length=1)
    source: str = Field(min_length=1)
    source_digest: Sha256
    purpose: str = Field(min_length=1)
    nodes: tuple[CanaryTraceNode, ...] = Field(min_length=1)
    status: CanaryTraceStatus
    proof_level: OracleProofLevel
    stop_reason: str | None = Field(default=None, min_length=1)
    evidence_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def validate_sequence(self) -> CanaryTrace:
        sequences = tuple(item.sequence for item in self.nodes)
        if sequences != tuple(range(1, len(self.nodes) + 1)):
            raise ValueError("Canary trace nodes must form one contiguous sequence")
        if (
            self.status is CanaryTraceStatus.BLOCKED_BY_POLICY
            and self.stop_reason != "BLOCKED_BY_RUNTIME_POLICY"
        ):
            raise ValueError("blocked Canary trace requires the policy stop reason")
        return self


class OracleResult(ContractModel):
    verdict: OracleVerdict
    facts: tuple[OracleFact, ...]
    required_providers: tuple[OracleProviderKind, ...]
    completed_providers: tuple[OracleProviderKind, ...]
    failed_providers: tuple[OracleProviderKind, ...]
    analysis_incomplete: bool
    reason: str = Field(min_length=1)

    @model_validator(mode="after")
    def validate_provider_coverage(self) -> OracleResult:
        required = set(self.required_providers)
        completed = set(self.completed_providers)
        failed = set(self.failed_providers)
        if completed & failed:
            raise ValueError("Oracle provider cannot be both completed and failed")
        missing = required - completed - failed
        if self.analysis_incomplete is not bool(failed or missing):
            raise ValueError("Oracle completeness must be derived from provider coverage")
        if self.analysis_incomplete and self.verdict is not OracleVerdict.UNKNOWN:
            raise ValueError("incomplete Oracle coverage must produce UNKNOWN")
        return self


class DynamicResult(ContractModel):
    result_id: str = Field(pattern=r"^dynamic_result_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24}$")
    candidate_id: str = Field(min_length=1)
    server_id: str = Field(min_length=1)
    source_sha256: Sha256
    profiles: tuple[DynamicProfile, ...]
    oracle: OracleResult
    canary_trace: CanaryTrace | None = None
    evidence_refs: tuple[str, ...]
    finding_status: DynamicFindingStatus = DynamicFindingStatus.NOT_CONFIRMED
    findings: tuple[Finding, ...] = ()
    dynamic_finding_ids: tuple[str, ...] = ()
    attack_paths: tuple[AttackPath, ...] = ()
    evidence_graph: EvidenceGraph | None = None
    source_cluster_ids: tuple[str, ...] = ()
    reviewed_static_finding_ids: tuple[str, ...] = ()
    previous_decision_id: str = Field(min_length=1)
    new_decision_id: str = Field(min_length=1)
    static_result_unchanged: bool = False
    analysis_incomplete: bool
    completed_at: UtcDatetime = Field(default_factory=utc_now)

    @model_validator(mode="after")
    def preserve_oracle_completeness(self) -> DynamicResult:
        if self.oracle.analysis_incomplete and not self.analysis_incomplete:
            raise ValueError("dynamic result must preserve Oracle incompleteness")
        finding_ids = tuple(item.finding_id for item in self.findings)
        if self.findings and tuple(sorted(finding_ids)) != tuple(
            sorted(self.dynamic_finding_ids)
        ):
            raise ValueError("dynamic Finding ids must identify exactly the returned findings")
        if any(
            item.verification.value not in {"confirmed", "not_confirmed"}
            for item in self.findings
        ):
            raise ValueError("dynamic findings support only confirmed or not_confirmed")
        expected_status = (
            DynamicFindingStatus.CONFIRMED
            if any(item.verification.value == "confirmed" for item in self.findings)
            else DynamicFindingStatus.NOT_CONFIRMED
        )
        if self.findings and self.finding_status is not expected_status:
            raise ValueError("dynamic Finding status must be derived from returned findings")
        if self.static_result_unchanged and self.previous_decision_id != self.new_decision_id:
            raise ValueError("isolated dynamic review cannot replace the static decision")
        return self


class RuntimeArtifact(ContractModel):
    artifact_id: str = Field(pattern=r"^runtime_artifact_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    source_sha256: Sha256
    artifact_sha256: Sha256
    runtime: str = Field(pattern=r"^(python|node|go)$")
    artifact_reference: str = Field(pattern=r"^runtime-artifact://[a-f0-9]{64}$")
    dependency_mode: str = Field(min_length=1)
    dependency_scope: str = Field(default=".", min_length=1)
    dependency_manifest: str | None = Field(default=None, min_length=1)
    environment_fidelity: str = Field(
        default="unresolved",
        pattern=(
            r"^(self_contained|hash_locked|locked|range_resolved|"
            r"import_inferred_verified|unresolved)$"
        ),
    )
    build_image: str = Field(min_length=1)
    lifecycle_scripts_disabled: bool
