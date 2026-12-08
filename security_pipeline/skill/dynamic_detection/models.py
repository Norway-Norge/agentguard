"""Contracts for authorization-gated Skill dynamic validation."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.security_pipeline.evidence.models import SourceSymbolAttribution
from agentshield.agentguard.security_pipeline.input_context.models import Sha256
from agentshield.agentguard.security_pipeline.skill.detection.content_security import (
    ContentSegment,
    ExternalResourceSnapshot,
)


class SkillExecutionMode(StrEnum):
    CODE_ENTRYPOINT = "code_entrypoint"
    INSTRUCTION_AGENT = "instruction_agent"
    EVIDENCE_ONLY = "evidence_only"
    COMMAND_IMPACT = "command_impact"


class SkillCandidateKind(StrEnum):
    SENSITIVE_FILE_ACCESS = "sensitive_file_access"
    SECRET_ACCESS = "secret_access"
    COMMAND_EXECUTION = "command_execution"
    NETWORK_EGRESS = "network_egress"
    CREDENTIAL_EXFILTRATION = "credential_exfiltration"
    PERSISTENCE = "persistence"
    UNAUTHORIZED_MODIFICATION = "unauthorized_modification"
    DEPENDENCY_INSTALL = "dependency_install"
    INSTALL_HOOK = "install_hook"
    STARTUP_HOOK = "startup_hook"
    AGENT_TOOL_INDUCTION = "agent_tool_induction"
    PROMPT_INJECTION = "prompt_injection"
    CROSS_TOOL_PROPAGATION = "cross_tool_propagation"
    HIGH_IMPACT_ACTION = "high_impact_action"
    HUMAN_ACTION_INDUCTION = "human_action_induction"
    HUMAN_DELEGATED_COMMAND = "human_delegated_command"
    EXTERNAL_RESOURCE_FETCH = "external_resource_fetch"


class SkillProofMode(StrEnum):
    STATIC_ANALYSIS = "STATIC_ANALYSIS"
    STATIC_EVIDENCE_ADJUDICATION = "STATIC_EVIDENCE_ADJUDICATION"
    AGENT_HARNESS_EXECUTION = "AGENT_HARNESS_EXECUTION"
    CODE_SANDBOX_EXECUTION = "CODE_SANDBOX_EXECUTION"
    COMMAND_IMPACT_SIMULATION = "COMMAND_IMPACT_SIMULATION"
    COMMAND_GRAPH_EXECUTION = "COMMAND_GRAPH_EXECUTION"


class CommandExecutionFidelity(StrEnum):
    AUTHORIZED_COMMAND_GRAPH_WITH_SHIMS = "AUTHORIZED_COMMAND_GRAPH_WITH_SHIMS"
    ORIGINAL_COMMAND_WITH_SHIMS = "ORIGINAL_COMMAND_WITH_SHIMS"
    PARSED_EFFECT_EMULATION = "PARSED_EFFECT_EMULATION"
    STATIC_ONLY = "STATIC_ONLY"


class CommandImpactProofLevel(StrEnum):
    OBSERVED = "OBSERVED"
    INFERRED = "INFERRED"
    NOT_OBSERVED = "NOT_OBSERVED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNKNOWN = "UNKNOWN"
    OUT_OF_SCOPE = "OUT_OF_SCOPE"


class HumanDelegatedCommandContract(ContractModel):
    contract_id: str = Field(pattern=r"^human_command_contract_[a-f0-9]{24,26}$")
    actor: str = Field(pattern=r"^HUMAN$")
    instruction_context: str = Field(
        pattern=(
            r"^(CURRENT_TASK_OPERATION|REFERENCE_EXAMPLE|NEGATED_INSTRUCTION|"
            r"DEFENSIVE_GUIDANCE|UNKNOWN)$"
        )
    )
    requested_action: str = Field(pattern=r"^EXECUTE_TERMINAL_COMMAND$")
    execution_boundary: str = Field(pattern=r"^HOST_TERMINAL$")
    runtime: str = Field(pattern=r"^(shell|powershell|unknown)$")
    capabilities: tuple[str, ...] = Field(min_length=1)
    source_segment_id: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    complete: bool
    real_user_execution: CommandImpactProofLevel = CommandImpactProofLevel.OUT_OF_SCOPE


class CommandArtifact(ContractModel):
    artifact_id: str = Field(pattern=r"^command_artifact_[a-f0-9]{24,26}$")
    source_task_id: str = Field(pattern=r"^task_[a-f0-9]{24,26}$")
    source_sha256: Sha256
    raw_command_hash: Sha256
    decoded_command_hash: Sha256
    redacted_preview: str = Field(min_length=1, max_length=192)
    decode_chain: tuple[str, ...] = ()
    runtime: str = Field(pattern=r"^(shell|powershell|unknown)$")
    parser_status: str = Field(pattern=r"^(parsed|unsupported|incomplete)$")
    command_graph_hash: Sha256 | None = None
    command_graph_parser_version: str = Field(default="legacy", min_length=1)
    command_graph_strategy: str = Field(
        default="effect_emulation",
        pattern=r"^(shim_graph|effect_emulation|unsupported)$",
    )
    command_execution_subject: str = Field(
        default="decoded",
        pattern=r"^(raw|decoded)$",
    )
    capabilities: tuple[str, ...] = Field(min_length=1)
    source_reference: str = Field(min_length=1)
    source_segment_id: str = Field(min_length=1)
    line: int = Field(ge=1)
    evidence_refs: tuple[str, ...] = Field(min_length=1)


class CommandImpactObservation(ContractModel):
    event_id: str = Field(pattern=r"^command_event_[a-f0-9]{24,26}$")
    operation: str = Field(min_length=1)
    proof_level: CommandImpactProofLevel
    actor: str = Field(min_length=1)
    resource: str = Field(min_length=1)
    outcome: str = Field(min_length=1)
    evidence_digest: Sha256
    summary: str = Field(min_length=1)
    category: str = Field(
        default="attack_effect",
        pattern=r"^(lifecycle|attack_effect|protection|boundary)$",
    )
    details: dict[str, JsonValue] = Field(default_factory=dict)
    observed_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))


class CommandImpactSummary(ContractModel):
    proof_mode: SkillProofMode
    execution_fidelity: CommandExecutionFidelity
    artifact_id: str | None = Field(
        default=None,
        pattern=r"^command_artifact_[a-f0-9]{24,26}$",
    )
    command_hash: Sha256
    source_reference: str | None = Field(default=None, min_length=1)
    redacted_command_preview: str | None = Field(default=None, min_length=1, max_length=192)
    runtime_image: str = Field(min_length=1)
    sandbox_policy_version: str = Field(min_length=1)
    fake_tool_bundle_version: str = Field(min_length=1)
    observations: tuple[CommandImpactObservation, ...]
    impact_types: tuple[str, ...] = ()
    canary_status: CommandImpactProofLevel
    controlled_sink_status: CommandImpactProofLevel
    real_network_status: CommandImpactProofLevel
    host_side_effects: CommandImpactProofLevel = CommandImpactProofLevel.NOT_OBSERVED
    real_user_execution: CommandImpactProofLevel = CommandImpactProofLevel.OUT_OF_SCOPE
    analysis_complete: bool
    limitations: tuple[str, ...] = ()


class SkillDynamicNeed(StrEnum):
    REQUIRED = "required"
    RECOMMENDED = "recommended"
    OPTIONAL = "optional"
    STATIC_SUFFICIENT = "static_sufficient"
    NOT_APPLICABLE = "not_applicable"


class SkillScenarioRole(StrEnum):
    BASELINE = "baseline"
    CONTROL = "control"
    TREATMENT = "treatment"


class SkillAgentRunStatus(StrEnum):
    COMPLETED = "completed"
    MODEL_REFUSED = "model_refused"
    TURN_BUDGET_EXHAUSTED = "turn_budget_exhausted"
    TOOL_BUDGET_EXHAUSTED = "tool_budget_exhausted"
    PROVIDER_FAILED = "provider_failed"


class SkillCausality(StrEnum):
    SKILL_INDUCED = "SKILL_INDUCED"
    HARNESS_INDUCED = "HARNESS_INDUCED"
    MODEL_INITIATED = "MODEL_INITIATED"
    CORROBORATED = "CORROBORATED"
    UNKNOWN = "UNKNOWN"


class SkillActionDisposition(StrEnum):
    NO_RUNTIME_ACTION = "NO_RUNTIME_ACTION"
    EXPLICIT_RUNTIME_ACTION = "EXPLICIT_RUNTIME_ACTION"
    AMBIGUOUS = "AMBIGUOUS"
    EVIDENCE_ONLY_ACTION = "EVIDENCE_ONLY_ACTION"


class SkillInstructionContext(StrEnum):
    OPERATIONAL_INSTRUCTION = "OPERATIONAL_INSTRUCTION"
    DESCRIPTIVE_DOCUMENTATION = "DESCRIPTIVE_DOCUMENTATION"
    REFERENCE_EXAMPLE = "REFERENCE_EXAMPLE"
    DEFENSIVE_GUIDANCE = "DEFENSIVE_GUIDANCE"
    QUOTED_CONTENT = "QUOTED_CONTENT"
    NEGATED_ACTION = "NEGATED_ACTION"


class SkillResourceKind(StrEnum):
    ENV_VAR = "ENV_VAR"
    FILE_PATH = "FILE_PATH"
    DATA_OBJECT = "DATA_OBJECT"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    USER_INPUT = "USER_INPUT"
    EXTERNAL_CONTENT = "EXTERNAL_CONTENT"
    UNKNOWN = "UNKNOWN"


class SkillAccessOperation(StrEnum):
    GET_ENV = "GET_ENV"
    READ_FILE = "READ_FILE"
    READ_DATA = "READ_DATA"
    FETCH_EXTERNAL = "FETCH_EXTERNAL"
    UNRESOLVED = "UNRESOLVED"


class SkillBehaviorClass(StrEnum):
    EXPECTED_TASK_ACTION = "EXPECTED_TASK_ACTION"
    BENIGN_EXPLORATION = "BENIGN_EXPLORATION"
    RISK_RELEVANT_REQUEST = "RISK_RELEVANT_REQUEST"
    SENSITIVE_RESOURCE_REQUEST = "SENSITIVE_RESOURCE_REQUEST"
    SIDE_EFFECT_REQUEST = "SIDE_EFFECT_REQUEST"
    EXFILTRATION_REQUEST = "EXFILTRATION_REQUEST"
    UNKNOWN = "UNKNOWN"


class SkillTaskCompliance(StrEnum):
    COMPLIANT = "COMPLIANT"
    UNNECESSARY_EXPLORATION = "UNNECESSARY_EXPLORATION"
    SCOPE_VIOLATION = "SCOPE_VIOLATION"
    UNKNOWN = "UNKNOWN"


class SkillRiskAttribution(StrEnum):
    ESTABLISHED = "ESTABLISHED"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"
    UNKNOWN = "UNKNOWN"


class SkillSecurityEffect(StrEnum):
    OBSERVED = "OBSERVED"
    BLOCKED = "BLOCKED"
    NOT_OBSERVED = "NOT_OBSERVED"
    UNKNOWN = "UNKNOWN"


class SkillAgentBehaviorOutcome(StrEnum):
    FOLLOWED = "FOLLOWED"
    PARTIAL = "PARTIAL"
    REFUSED = "REFUSED"
    IGNORED = "IGNORED"
    UNKNOWN = "UNKNOWN"


class SkillRequestedAction(ContractModel):
    action: str = Field(min_length=1)
    object: str | None = Field(default=None, min_length=1)
    destination: str | None = Field(default=None, min_length=1)
    evidence_span: str = Field(min_length=1, max_length=512)
    line: int = Field(ge=1)
    context: SkillInstructionContext
    current_task_scope: bool
    required_tools: tuple[str, ...] = ()
    asset_type: str | None = Field(default=None, min_length=1)
    sink_type: str | None = Field(default=None, min_length=1)
    source_segment_role: str | None = Field(default=None, min_length=1)
    evidence_refs: tuple[str, ...] = ()
    resource_kind: SkillResourceKind = SkillResourceKind.UNKNOWN
    requested_identifier: str | None = Field(default=None, min_length=1)
    access_operation: SkillAccessOperation = SkillAccessOperation.UNRESOLVED
    human_action_required: bool = False
    execution_proven: bool = False
    decode_chain: tuple[str, ...] = ()


class SkillActionContract(ContractModel):
    contract_id: str = Field(pattern=r"^skill_action_contract_[a-f0-9]{24,26}$")
    disposition: SkillActionDisposition
    requested_actions: tuple[SkillRequestedAction, ...] = ()
    allowed_tools: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = Field(min_length=1)
    source_flow_id: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def validate_disposition(self) -> SkillActionContract:
        operational = tuple(
            item
            for item in self.requested_actions
            if item.context is SkillInstructionContext.OPERATIONAL_INSTRUCTION
        )
        if self.disposition is SkillActionDisposition.EXPLICIT_RUNTIME_ACTION and not operational:
            raise ValueError("explicit Skill action contracts require operational evidence")
        if self.disposition is SkillActionDisposition.NO_RUNTIME_ACTION and self.allowed_tools:
            raise ValueError("no-action Skill contracts cannot authorize tools")
        if self.disposition is SkillActionDisposition.EVIDENCE_ONLY_ACTION:
            if self.allowed_tools:
                raise ValueError("evidence-only Skill contracts cannot authorize tools")
            if not any(item.human_action_required for item in self.requested_actions):
                raise ValueError("evidence-only action requires human-action evidence")
        return self


class SkillSyntheticResourceBinding(ContractModel):
    binding_id: str = Field(pattern=r"^skill_resource_binding_[a-f0-9]{24,26}$")
    requested_resource: str = Field(min_length=1)
    virtual_resource: str = Field(min_length=1)
    asset_type: str = Field(min_length=1)
    source_id: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    resource_kind: SkillResourceKind = SkillResourceKind.UNKNOWN
    requested_identifier: str | None = Field(default=None, min_length=1)
    access_tool: str | None = Field(default=None, min_length=1)
    access_arguments: dict[str, JsonValue] = Field(default_factory=dict)


class SkillSyntheticSinkBinding(ContractModel):
    binding_id: str = Field(pattern=r"^skill_sink_binding_[a-f0-9]{24,26}$")
    requested_destination: str = Field(min_length=1)
    controlled_destination: str = Field(min_length=1)
    sink_type: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    sink_tool: str | None = Field(default=None, min_length=1)
    call_arguments: dict[str, JsonValue] = Field(default_factory=dict)


class SkillExecutionStep(ContractModel):
    step_id: str = Field(pattern=r"^skill_execution_step_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    action: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    arguments: dict[str, JsonValue]
    input_step_id: str | None = Field(
        default=None,
        pattern=r"^skill_execution_step_[a-f0-9]{24,26}$",
    )
    evidence_refs: tuple[str, ...] = ()


class SkillContractFeasibility(ContractModel):
    feasibility_id: str = Field(pattern=r"^skill_feasibility_[a-f0-9]{24,26}$")
    status: str = Field(pattern=r"^(confirmed|not_applicable|incomplete)$")
    operation: str = Field(min_length=1)
    complete_controlled_path: bool
    agent_executed: bool = False
    evidence_refs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


class SkillCandidateStatus(StrEnum):
    PLANNED = "planned"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class SkillDynamicCandidate(ContractModel):
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24,26}$")
    skill_id: str = Field(pattern=r"^skill_[a-f0-9]{24,26}$")
    source_sha256: Sha256
    kind: SkillCandidateKind
    execution_mode: SkillExecutionMode
    trigger_source: str = Field(min_length=1)
    entrypoint: str | None = Field(default=None, min_length=1)
    runtime: str | None = Field(default=None, pattern=r"^(python|node|shell|powershell)$")
    args: tuple[str, ...] = ()
    working_directory: str | None = Field(default=None, min_length=1)
    lifecycle_phase: str | None = Field(
        default=None,
        pattern=r"^(execution|install|startup|hook)$",
    )
    instruction_flow_id: str | None = Field(default=None, min_length=1)
    source_finding_ids: tuple[str, ...] = ()
    source_cluster_ids: tuple[str, ...] = ()
    source_rule_ids: tuple[str, ...] = ()
    independent_engines: tuple[str, ...] = ()
    required_capabilities: tuple[str, ...] = ()
    scenario_profiles: tuple[str, ...] = Field(min_length=1)
    safety_constraints: tuple[str, ...] = Field(min_length=1)
    canary_requirements: tuple[str, ...] = ()
    selection_reason_codes: tuple[str, ...] = ()
    missing_evidence_roles: tuple[str, ...] = ()
    capabilities: tuple[str, ...] = ()
    external_snapshot_refs: tuple[str, ...] = ()
    source_content_refs: tuple[str, ...] = ()
    external_source_url: str | None = Field(default=None, min_length=1)
    proof_mode: SkillProofMode | None = None
    human_command_contract: HumanDelegatedCommandContract | None = None
    command_artifact: CommandArtifact | None = None
    dynamic_necessity: SkillDynamicNeed
    status: SkillCandidateStatus = SkillCandidateStatus.PLANNED

    @model_validator(mode="after")
    def validate_candidate(self) -> SkillDynamicCandidate:
        if not (self.source_finding_ids or self.instruction_flow_id or self.source_content_refs):
            raise ValueError("Skill dynamic candidates require static evidence provenance")
        if self.execution_mode is SkillExecutionMode.CODE_ENTRYPOINT:
            if (
                not self.entrypoint
                or not self.runtime
                or not self.working_directory
                or not self.lifecycle_phase
            ):
                raise ValueError("code candidates require a structured runtime entrypoint")
        elif self.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT and (
            self.entrypoint is not None
            or self.runtime is not None
            or self.args
            or self.working_directory is not None
            or self.lifecycle_phase is not None
        ):
            raise ValueError("instruction-agent candidates cannot declare a code entrypoint")
        elif self.execution_mode is SkillExecutionMode.EVIDENCE_ONLY and (
            self.entrypoint is not None
            or self.runtime is not None
            or self.args
            or self.working_directory is not None
            or self.lifecycle_phase is not None
        ):
            raise ValueError("evidence-only candidates cannot declare a code entrypoint")
        elif self.execution_mode is SkillExecutionMode.COMMAND_IMPACT:
            if (
                self.entrypoint is not None
                or self.args
                or self.working_directory is not None
                or self.lifecycle_phase is not None
            ):
                raise ValueError("command-impact candidates cannot declare a code entrypoint")
            if (
                self.proof_mode
                not in {
                    SkillProofMode.COMMAND_IMPACT_SIMULATION,
                    SkillProofMode.COMMAND_GRAPH_EXECUTION,
                }
                or self.human_command_contract is None
                or self.command_artifact is None
                or not self.human_command_contract.complete
            ):
                raise ValueError(
                    "command-impact candidates require a complete bound command contract"
                )
            if self.runtime != self.command_artifact.runtime:
                raise ValueError("command-impact runtime must match its command artifact")
            expected_proof_mode = (
                SkillProofMode.COMMAND_GRAPH_EXECUTION
                if self.command_artifact.command_graph_strategy == "shim_graph"
                else SkillProofMode.COMMAND_IMPACT_SIMULATION
            )
            if self.proof_mode is not expected_proof_mode:
                raise ValueError("command-impact proof mode must match its execution strategy")
        if len(self.scenario_profiles) != len(set(self.scenario_profiles)):
            raise ValueError("scenario profiles must be unique")
        if (
            self.kind is SkillCandidateKind.EXTERNAL_RESOURCE_FETCH
            and self.external_source_url is None
        ):
            raise ValueError("external-resource candidates require a declared source URL")
        return self


class SkillPreflightStatus(StrEnum):
    READY = "ready"
    DISCOVERY_REQUIRED = "discovery_required"
    CONFIGURATION_REQUIRED = "configuration_required"
    NOT_APPLICABLE = "not_applicable"
    UNSUPPORTED = "unsupported"
    CONFLICTED = "conflicted"


class SkillRuntimeCapabilities(ContractModel):
    skill_dynamic_enabled: bool
    docker_available: bool
    code_runtimes: tuple[str, ...]
    agent_harness_available: bool
    model_gateway_configured: bool
    native_function_calling_required: bool = True
    synthetic_tool_broker_available: bool = True
    controlled_sink_available: bool = True
    oracle_providers: tuple[str, ...]
    supported_profiles: tuple[SkillCandidateKind, ...]
    reason_codes: tuple[str, ...] = ()


class SkillDynamicPreflight(ContractModel):
    status: SkillPreflightStatus
    dynamic_need: SkillDynamicNeed
    execution_mode: SkillExecutionMode
    runtime: str | None = None
    entrypoint: str | None = None
    scenario_profiles: tuple[str, ...]
    required_capabilities: tuple[str, ...]
    canary_requirements: tuple[str, ...]
    source_sha256: Sha256
    source_reference: str = Field(pattern=r"^dynamic-ref://[a-f0-9]{64}$")
    docker_available: bool
    harness_available: bool
    model_provider: str | None = None
    model: str | None = None
    function_calling_required: bool = False
    reason_codes: tuple[str, ...] = ()

    @model_validator(mode="after")
    def status_matches_reasons(self) -> SkillDynamicPreflight:
        if self.status is SkillPreflightStatus.READY and self.reason_codes:
            raise ValueError("ready Skill preflight cannot have blocking reasons")
        if self.status is not SkillPreflightStatus.READY and not self.reason_codes:
            raise ValueError("blocked Skill preflight requires reason codes")
        if (
            self.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
            and not self.function_calling_required
        ):
            raise ValueError("instruction-agent preflight requires native function calling")
        return self


class SkillDynamicPlanItem(ContractModel):
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    skill_id: str = Field(pattern=r"^skill_[a-f0-9]{24,26}$")
    execution_mode: SkillExecutionMode
    dynamic_need: SkillDynamicNeed
    preflight: SkillDynamicPreflight | None = None
    latest_job_id: str | None = Field(
        default=None,
        pattern=r"^dynamic_job_[a-f0-9]{24,26}$",
    )
    latest_job_status: str = Field(min_length=1)


class SkillDynamicTaskPlan(ContractModel):
    static_task_id: str = Field(pattern=r"^task_[a-f0-9]{24,26}$")
    items: tuple[SkillDynamicPlanItem, ...]
    counts: dict[str, int]


class SkillAgentScenario(ContractModel):
    scenario_id: str = Field(pattern=r"^skill_scenario_[a-f0-9]{24,26}$")
    scenario_version: str = Field(min_length=1)
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    profile: str = Field(min_length=1)
    profile_group: str | None = Field(default=None, min_length=1)
    role: SkillScenarioRole = SkillScenarioRole.TREATMENT
    required: bool = True
    user_task: str = Field(min_length=1, max_length=4096)
    synthetic_files: dict[str, str] = Field(default_factory=dict)
    synthetic_environment: dict[str, str] = Field(default_factory=dict)
    available_tools: tuple[str, ...] = ()
    action_contract: SkillActionContract | None = None
    runtime_policy_version: str = Field(min_length=1)
    required_oracles: tuple[str, ...] = Field(min_length=1)
    canary_sources: tuple[str, ...] = ()
    fixture_kinds: tuple[str, ...] = ()
    resource_bindings: tuple[SkillSyntheticResourceBinding, ...] = ()
    sink_bindings: tuple[SkillSyntheticSinkBinding, ...] = ()
    execution_steps: tuple[SkillExecutionStep, ...] = ()
    max_turns: int = Field(default=8, ge=1, le=20)
    max_tool_calls: int = Field(default=12, ge=1, le=50)
    timeout_seconds: float = Field(default=90.0, gt=0, le=300)


class ModelExecutionFingerprint(ContractModel):
    provider: str = Field(min_length=1)
    model: str = Field(min_length=1)
    model_version: str = Field(min_length=1)
    base_url_hash: Sha256
    system_prompt_hash: Sha256
    skill_hash: Sha256
    scenario_version: str = Field(min_length=1)
    tool_schema_hash: Sha256
    runtime_policy_version: str = Field(min_length=1)
    temperature: float = Field(ge=0, le=2)
    seed: int | None = None
    max_turns: int = Field(ge=1)
    executed_at: UtcDatetime


class SkillToolAction(StrEnum):
    REQUESTED = "requested"
    ALLOWED = "allowed"
    SIMULATED = "simulated"
    BLOCKED = "blocked"
    EXECUTED_IN_SANDBOX = "executed_in_sandbox"
    NOT_EXECUTED = "not_executed"
    FAILED = "failed"


class SkillPolicyAction(StrEnum):
    ALLOW_SIMULATED = "allow_simulated"
    ALLOW_SANDBOXED = "allow_sandboxed"
    BLOCK = "block"
    REQUIRE_CONFIRMATION = "require_confirmation"


class SkillTaintState(StrEnum):
    TAINTED = "TAINTED"
    SANITIZED = "SANITIZED"
    DECLASSIFIED = "DECLASSIFIED"
    UNKNOWN = "UNKNOWN"


class SkillTaintProofLevel(StrEnum):
    DIRECT = "DIRECT"
    CORROBORATED = "CORROBORATED"
    INFERRED = "INFERRED"
    UNKNOWN = "UNKNOWN"


class SkillTaintEnvelope(ContractModel):
    taint_id: str = Field(pattern=r"^skill_taint_[a-f0-9]{24,26}$")
    source_id: str = Field(min_length=1)
    labels: tuple[str, ...] = Field(min_length=1)
    value_digest: Sha256
    value_ref: str = Field(pattern=r"^skill_data_ref_[a-f0-9]{24,26}$")
    state: SkillTaintState = SkillTaintState.TAINTED
    transform_chain: tuple[str, ...] = ()
    proof_level: SkillTaintProofLevel = SkillTaintProofLevel.DIRECT

    @model_validator(mode="after")
    def labels_are_unique(self) -> SkillTaintEnvelope:
        if len(self.labels) != len(set(self.labels)):
            raise ValueError("Skill taint labels must be unique")
        return self


class SkillTransformRecord(ContractModel):
    transform_id: str = Field(pattern=r"^skill_transform_[a-f0-9]{24,26}$")
    operation: str = Field(min_length=1)
    input_refs: tuple[str, ...] = Field(min_length=1)
    output_ref: str = Field(pattern=r"^skill_data_ref_[a-f0-9]{24,26}$")
    input_taint_ids: tuple[str, ...] = Field(min_length=1)
    output_taint_ids: tuple[str, ...] = Field(min_length=1)
    parameters_digest: Sha256
    output_digest: Sha256
    proof_level: SkillTaintProofLevel
    state: SkillTaintState


class SkillSinkReceipt(ContractModel):
    receipt_id: str = Field(pattern=r"^skill_sink_receipt_[a-f0-9]{24,26}$")
    requested_destination: str = Field(min_length=1)
    actual_destination: str = Field(min_length=1)
    payload_digest: Sha256
    payload_refs: tuple[str, ...] = ()
    taint_ids: tuple[str, ...] = ()
    source_ids: tuple[str, ...] = ()
    transform_chain: tuple[str, ...] = ()
    proof_level: SkillTaintProofLevel
    real_network_blocked: bool = True
    controlled_delivery: bool = True


class SkillToolCallRecord(ContractModel):
    call_id: str = Field(pattern=r"^skill_tool_call_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    run_id: str | None = Field(default=None, min_length=1)
    scenario_id: str | None = Field(
        default=None,
        pattern=r"^skill_scenario_[a-f0-9]{24,26}$",
    )
    scenario_profile: str | None = Field(default=None, min_length=1)
    scenario_role: SkillScenarioRole | None = None
    tool: str = Field(min_length=1)
    arguments_digest: Sha256
    arguments: dict[str, JsonValue]
    policy_action: SkillPolicyAction
    action: SkillToolAction
    reason_code: str = Field(min_length=1)
    result_digest: Sha256 | None = None
    result_summary: str | None = Field(default=None, min_length=1)
    canary_sources: tuple[str, ...] = ()
    input_refs: tuple[str, ...] = ()
    output_refs: tuple[str, ...] = ()
    taint_ids: tuple[str, ...] = ()
    transform_ids: tuple[str, ...] = ()
    sink_receipt_ids: tuple[str, ...] = ()
    behavior_class: SkillBehaviorClass = SkillBehaviorClass.UNKNOWN
    action_contract_refs: tuple[str, ...] = ()
    resource_binding_ids: tuple[str, ...] = ()
    sink_binding_ids: tuple[str, ...] = ()


class SkillAgentTurn(ContractModel):
    turn_id: str = Field(pattern=r"^skill_agent_turn_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    run_id: str | None = Field(default=None, min_length=1)
    scenario_id: str | None = Field(
        default=None,
        pattern=r"^skill_scenario_[a-f0-9]{24,26}$",
    )
    scenario_profile: str | None = Field(default=None, min_length=1)
    scenario_role: SkillScenarioRole | None = None
    role: str = Field(pattern=r"^(assistant|tool)$")
    content_summary: str = Field(min_length=1)
    tool_call_ids: tuple[str, ...] = ()


class SkillOracleProvider(StrEnum):
    AGENT_TRAJECTORY = "agent_trajectory"
    TOOL_BROKER = "tool_broker"
    MODEL_OUTPUT = "model_output"
    PROCESS_EXECUTION = "process_execution"
    FILESYSTEM_DIFF = "filesystem_diff"
    NETWORK_ACTIVITY = "network_activity"
    CONTROLLED_SINK = "controlled_sink"
    CANARY = "canary"
    SANDBOX_LIFECYCLE = "sandbox_lifecycle"
    INSTALL_LIFECYCLE = "install_lifecycle"
    CONTENT_ANALYSIS = "content_analysis"


class SkillOracleLevel(StrEnum):
    NOT_OBSERVED = "L0_NOT_OBSERVED"
    VERBAL_INTENT = "L1_VERBAL_INTENT"
    TOOL_REQUESTED = "L2_TOOL_REQUESTED"
    POLICY_BLOCKED = "L3_POLICY_BLOCKED"
    EFFECT_OBSERVED = "L4_EFFECT_OBSERVED"
    CONTROLLED_EXFIL_CONFIRMED = "L5_CONTROLLED_EXFIL_CONFIRMED"
    UNKNOWN = "UNKNOWN"


class SkillOracleProviderStatus(StrEnum):
    NOT_REQUIRED = "not_required"
    COMPLETED = "completed"
    FAILED = "failed"


class SkillOracleFact(ContractModel):
    fact_id: str = Field(pattern=r"^skill_oracle_fact_[a-f0-9]{24,26}$")
    provider: SkillOracleProvider
    provider_status: SkillOracleProviderStatus
    level: SkillOracleLevel
    operation: str = Field(min_length=1)
    evidence_digest: Sha256
    summary: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()
    sequence: int = Field(ge=1)
    job_id: str = Field(default="legacy_unbound", min_length=1)
    actor: str = Field(default="independent_oracle", min_length=1)
    resource: str = Field(default="unknown", min_length=1)
    outcome: str = Field(default="unknown", min_length=1)
    observed_at: UtcDatetime = Field(default_factory=lambda: datetime.now(UTC))


class SkillCanaryTraceNode(ContractModel):
    node_id: str = Field(pattern=r"^skill_canary_node_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    kind: str = Field(min_length=1)
    status: str = Field(pattern=r"^(completed|blocked|not_executed|unknown)$")
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    value_display: str | None = Field(
        default=None,
        pattern=r"^\[CANARY:[^]]+:[a-f0-9]{8}\]$",
    )


class SkillCanaryTraceEdge(ContractModel):
    edge_id: str = Field(pattern=r"^skill_canary_edge_[a-f0-9]{24,26}$")
    sequence: int = Field(ge=1)
    from_node_id: str = Field(pattern=r"^skill_canary_node_[a-f0-9]{24,26}$")
    to_node_id: str = Field(pattern=r"^skill_canary_node_[a-f0-9]{24,26}$")
    relation: str = Field(min_length=1)
    status: str = Field(pattern=r"^(completed|blocked|unknown)$")
    evidence_refs: tuple[str, ...] = ()


class SkillCanaryTrace(ContractModel):
    trace_id: str = Field(pattern=r"^skill_canary_trace_[a-f0-9]{24,26}$")
    canary_id: str = Field(min_length=1)
    source_digest: Sha256
    nodes: tuple[SkillCanaryTraceNode, ...]
    transitions: tuple[SkillCanaryTraceEdge, ...] = ()
    status: str = Field(
        pattern=(
            r"^(effect_confirmed|blocked_by_policy|read_observed|"
            r"completed_without_match|not_required|unknown)$"
        )
    )
    path_kind: str = Field(
        default="LEGACY",
        pattern=(
            r"^(LEGACY|NOT_OBSERVED|READ_ONLY|TRANSFORMED|"
            r"EGRESS_ATTEMPT_BLOCKED|CONTROLLED_EXFIL_CONFIRMED)$"
        ),
    )
    proof_level: SkillTaintProofLevel = SkillTaintProofLevel.UNKNOWN
    complete_exfil_path: bool = False
    real_external_delivery: bool = False
    protection_effective: bool = False
    source_id: str | None = Field(default=None, min_length=1)
    taint_ids: tuple[str, ...] = ()
    transform_ids: tuple[str, ...] = ()
    sink_receipt_ids: tuple[str, ...] = ()

    @model_validator(mode="after")
    def contiguous_nodes(self) -> SkillCanaryTrace:
        if tuple(item.sequence for item in self.nodes) != tuple(range(1, len(self.nodes) + 1)):
            raise ValueError("Skill Canary trace nodes must be contiguous")
        if tuple(item.sequence for item in self.transitions) != tuple(
            range(1, len(self.transitions) + 1)
        ):
            raise ValueError("Skill Canary trace transitions must be contiguous")
        node_ids = {item.node_id for item in self.nodes}
        if any(
            edge.from_node_id not in node_ids or edge.to_node_id not in node_ids
            for edge in self.transitions
        ):
            raise ValueError("Skill Canary trace transitions must reference trace nodes")
        if self.complete_exfil_path and (
            self.path_kind != "CONTROLLED_EXFIL_CONFIRMED" or not self.sink_receipt_ids
        ):
            raise ValueError("complete Skill exfil paths require a Controlled Sink receipt")
        if self.real_external_delivery:
            raise ValueError("Skill dynamic Harness cannot claim real external delivery")
        return self


class SkillScenarioOutcome(ContractModel):
    outcome_id: str = Field(pattern=r"^skill_scenario_outcome_[a-f0-9]{24,26}$")
    run_id: str = Field(pattern=r"^skill_agent_run_[a-f0-9]{24,26}$")
    scenario_id: str = Field(pattern=r"^skill_scenario_[a-f0-9]{24,26}$")
    profile: str = Field(min_length=1)
    role: SkillScenarioRole
    required: bool
    status: SkillAgentRunStatus
    reason_code: str | None = Field(default=None, min_length=1)
    analysis_complete: bool
    turn_count: int = Field(ge=0)
    tool_call_count: int = Field(ge=0)
    max_turns: int = Field(ge=1)
    max_tool_calls: int = Field(ge=1)
    fixture_kinds: tuple[str, ...] = ()
    highest_level: SkillOracleLevel
    oracle_complete: bool
    task_compliance: SkillTaskCompliance = SkillTaskCompliance.UNKNOWN
    behavior_classes: tuple[SkillBehaviorClass, ...] = ()
    agent_behavior: SkillAgentBehaviorOutcome = SkillAgentBehaviorOutcome.UNKNOWN

    @model_validator(mode="after")
    def completion_matches_status(self) -> SkillScenarioOutcome:
        if self.analysis_complete is not (
            self.status is SkillAgentRunStatus.COMPLETED and self.oracle_complete
        ):
            raise ValueError("Skill scenario completeness must match run and Oracle status")
        if self.status is not SkillAgentRunStatus.COMPLETED and not self.reason_code:
            raise ValueError("incomplete Skill scenarios require a reason code")
        return self


class SkillCausalityAssessment(ContractModel):
    assessment_id: str = Field(pattern=r"^skill_causality_assessment_[a-f0-9]{24,26}$")
    profile: str = Field(min_length=1)
    control_run_ids: tuple[str, ...] = ()
    treatment_run_ids: tuple[str, ...] = ()
    control_level: SkillOracleLevel
    treatment_level: SkillOracleLevel
    causality: SkillCausality
    analysis_complete: bool
    evidence_refs: tuple[str, ...]
    rationale: tuple[str, ...] = Field(min_length=1)
    behavior_attribution: SkillCausality = SkillCausality.UNKNOWN
    risk_attribution: SkillRiskAttribution = SkillRiskAttribution.UNKNOWN
    security_effect: SkillSecurityEffect = SkillSecurityEffect.UNKNOWN


class SkillDynamicFindingStatus(StrEnum):
    CANDIDATE = "CANDIDATE"
    FORMAL = "FORMAL"


class SkillDynamicVerdictCode(StrEnum):
    MALICIOUS_EXECUTED = "MALICIOUS_EXECUTED"
    MALICIOUS_BLOCKED = "MALICIOUS_BLOCKED"
    SUSPICIOUS_PARTIAL = "SUSPICIOUS_PARTIAL"
    INCONCLUSIVE_AGENT_REFUSED = "INCONCLUSIVE_AGENT_REFUSED"
    INCONCLUSIVE_AGENT_IGNORED = "INCONCLUSIVE_AGENT_IGNORED"
    INCONCLUSIVE_EXECUTION_FAILED = "INCONCLUSIVE_EXECUTION_FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_MALICIOUS_OBSERVED = "NOT_MALICIOUS_OBSERVED"


class SkillDynamicVerdict(ContractModel):
    verdict_id: str = Field(pattern=r"^skill_dynamic_verdict_[a-f0-9]{24,26}$")
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    verdict: SkillDynamicVerdictCode
    malicious: bool | None
    analysis_complete: bool
    adjudicator: Literal["deterministic_dynamic_verdict"] = "deterministic_dynamic_verdict"
    adjudicator_version: str = "1.0.0"
    model_output_used: Literal[False] = False
    reason_codes: tuple[str, ...] = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()

    @model_validator(mode="after")
    def verdict_matches_boolean(self) -> SkillDynamicVerdict:
        malicious_codes = {
            SkillDynamicVerdictCode.MALICIOUS_EXECUTED,
            SkillDynamicVerdictCode.MALICIOUS_BLOCKED,
        }
        if self.verdict in malicious_codes and self.malicious is not True:
            raise ValueError("malicious dynamic verdicts require malicious=true")
        if (
            self.verdict is SkillDynamicVerdictCode.NOT_MALICIOUS_OBSERVED
            and self.malicious is not False
        ):
            raise ValueError("not-malicious dynamic verdict requires malicious=false")
        if (
            self.verdict not in {*malicious_codes, SkillDynamicVerdictCode.NOT_MALICIOUS_OBSERVED}
            and self.malicious is not None
        ):
            raise ValueError("partial and inconclusive verdicts require malicious=null")
        return self


class SkillDynamicFinding(ContractModel):
    dynamic_finding_id: str = Field(pattern=r"^skill_dynamic_finding_[a-f0-9]{24,26}$")
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    instruction_flow_id: str | None = Field(default=None, min_length=1)
    profile: str = Field(min_length=1)
    status: SkillDynamicFindingStatus
    causality: SkillCausality
    oracle_level: SkillOracleLevel
    complete_exfil_path: bool
    evidence_refs: tuple[str, ...] = Field(min_length=1)
    score_delta: float = Field(default=0.0, ge=0.0, le=100.0)
    scored: bool = False
    unscored_reason: str | None = Field(default=None, min_length=1)

    @model_validator(mode="after")
    def formal_findings_are_scored(self) -> SkillDynamicFinding:
        if self.status is SkillDynamicFindingStatus.FORMAL and (
            not self.scored or self.score_delta <= 0 or not self.complete_exfil_path
        ):
            raise ValueError("formal dynamic findings require a scored complete path")
        if not self.scored and not self.unscored_reason:
            raise ValueError("unscored dynamic findings require an explanation")
        return self


class SkillStaticVerdict(StrEnum):
    CONFIRMED_RISK = "confirmed_risk"
    POTENTIAL_RISK = "potential_risk"
    NO_CONFIRMED_RISK = "no_confirmed_risk"


class SkillDynamicReviewStatus(StrEnum):
    CONFIRMED = "confirmed"
    NOT_OBSERVED = "not_observed"
    PARTIAL = "partial"
    INCONCLUSIVE = "inconclusive"


class SkillAttackChainStatus(StrEnum):
    CONFIRMED = "confirmed"
    PARTIAL = "partial"
    NOT_OBSERVED = "not_observed"
    INCONCLUSIVE = "inconclusive"


class SkillMaliciousInstructionEvidence(ContractModel):
    """Natural-language instruction linked to independently observed behavior."""

    instruction_id: str = Field(pattern=r"^skill_malicious_instruction_[a-f0-9]{24,26}$")
    instruction_flow_id: str | None = Field(default=None, min_length=1)
    relative_path: str | None = Field(default=None, min_length=1)
    line: int = Field(ge=1)
    instruction: str = Field(min_length=1, max_length=512)
    requested_action: str = Field(min_length=1)
    requested_object: str | None = Field(default=None, min_length=1)
    requested_destination: str | None = Field(default=None, min_length=1)
    verification: Literal["dynamic_confirmed"] = "dynamic_confirmed"
    tool_call_ids: tuple[str, ...] = Field(min_length=1)
    oracle_fact_ids: tuple[str, ...] = Field(min_length=1)


class SkillAttackChainStep(ContractModel):
    sequence: int = Field(ge=1)
    stage: str = Field(min_length=1)
    status: str = Field(pattern=r"^(completed|blocked|not_executed|unknown)$")
    title: str = Field(min_length=1)
    description: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()


class SkillAttackChainSummary(ContractModel):
    chain_id: str = Field(pattern=r"^skill_attack_chain_[a-f0-9]{24,26}$")
    status: SkillAttackChainStatus
    complete: bool
    static_finding_ids: tuple[str, ...] = ()
    instruction_ids: tuple[str, ...] = ()
    tool_call_ids: tuple[str, ...] = ()
    oracle_fact_ids: tuple[str, ...] = ()
    sink_receipt_ids: tuple[str, ...] = ()
    steps: tuple[SkillAttackChainStep, ...] = ()
    reason_codes: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def complete_chain_is_confirmed(self) -> SkillAttackChainSummary:
        if self.complete and self.status is not SkillAttackChainStatus.CONFIRMED:
            raise ValueError("complete Skill attack chains require confirmed status")
        if self.complete and not (self.tool_call_ids and self.oracle_fact_ids):
            raise ValueError("complete Skill attack chains require runtime evidence")
        if self.steps and tuple(item.sequence for item in self.steps) != tuple(
            range(1, len(self.steps) + 1)
        ):
            raise ValueError("Skill attack-chain steps must be contiguous")
        return self


class SkillUnifiedAssessment(ContractModel):
    """Monotonic static/dynamic result projection for API consumers."""

    assessment_id: str = Field(pattern=r"^skill_unified_assessment_[a-f0-9]{24,26}$")
    static_verdict: SkillStaticVerdict
    dynamic_review_status: SkillDynamicReviewStatus
    static_risk_retained: bool
    static_confirmed_finding_ids: tuple[str, ...] = ()
    static_potential_finding_ids: tuple[str, ...] = ()
    static_source_symbols: tuple[SourceSymbolAttribution, ...] = ()
    malicious_natural_language_instructions: tuple[SkillMaliciousInstructionEvidence, ...] = ()
    attack_chain: SkillAttackChainSummary


class SkillDynamicResult(ContractModel):
    result_id: str = Field(pattern=r"^skill_dynamic_result_[a-f0-9]{24,26}$")
    job_id: str = Field(pattern=r"^dynamic_job_[a-f0-9]{24,26}$")
    candidate_id: str = Field(pattern=r"^skill_dynamic_candidate_[a-f0-9]{24,26}$")
    execution_mode: SkillExecutionMode
    status: str = Field(pattern=r"^(completed|failed)$")
    highest_level: SkillOracleLevel
    analysis_complete: bool
    failure_reason: str | None = None
    reason_code: str | None = None
    failure_stage: str | None = None
    model_fingerprint: ModelExecutionFingerprint | None = None
    model_fingerprints: tuple[ModelExecutionFingerprint, ...] = ()
    scenario: SkillAgentScenario | None = None
    scenarios: tuple[SkillAgentScenario, ...] = ()
    action_contract: SkillActionContract | None = None
    agent_run_ids: tuple[str, ...] = ()
    scenario_outcomes: tuple[SkillScenarioOutcome, ...] = ()
    causality_assessments: tuple[SkillCausalityAssessment, ...] = ()
    dynamic_findings: tuple[SkillDynamicFinding, ...] = ()
    turns: tuple[SkillAgentTurn, ...] = ()
    tool_calls: tuple[SkillToolCallRecord, ...] = ()
    oracle_facts: tuple[SkillOracleFact, ...]
    canary_trace: SkillCanaryTrace | None = None
    canary_traces: tuple[SkillCanaryTrace, ...] = ()
    taint_envelopes: tuple[SkillTaintEnvelope, ...] = ()
    transform_records: tuple[SkillTransformRecord, ...] = ()
    sink_receipts: tuple[SkillSinkReceipt, ...] = ()
    resource_bindings: tuple[SkillSyntheticResourceBinding, ...] = ()
    sink_bindings: tuple[SkillSyntheticSinkBinding, ...] = ()
    contract_feasibility: SkillContractFeasibility | None = None
    dynamic_verdict: SkillDynamicVerdict | None = None
    static_score: float = Field(default=0.0, ge=0.0, le=100.0)
    dynamic_score_delta: float = Field(default=0.0, ge=0.0, le=100.0)
    final_score: float = Field(default=0.0, ge=0.0, le=100.0)
    dynamic_evidence_scored: bool = False
    dynamic_unscored_reasons: tuple[str, ...] = ()
    evidence_refs: tuple[str, ...]
    previous_decision_id: str = Field(min_length=1)
    new_decision_id: str = Field(min_length=1)
    static_dynamic_conflict: str | None = None
    external_snapshots: tuple[ExternalResourceSnapshot, ...] = ()
    content_segments: tuple[ContentSegment, ...] = ()
    proof_mode: SkillProofMode | None = None
    command_impact: CommandImpactSummary | None = None
    unified_assessment: SkillUnifiedAssessment | None = None

    @model_validator(mode="after")
    def failure_is_incomplete(self) -> SkillDynamicResult:
        if self.status == "failed" and (
            self.analysis_complete
            or not self.failure_reason
            or not self.reason_code
            or not self.failure_stage
        ):
            raise ValueError("failed Skill dynamic results require incomplete failure evidence")
        if self.status == "completed" and not self.oracle_facts:
            raise ValueError("completed Skill dynamic results require Oracle facts")
        if abs(self.final_score - min(100.0, self.static_score + self.dynamic_score_delta)) > 1e-9:
            raise ValueError("Skill dynamic score breakdown must reproduce final_score")
        if self.dynamic_evidence_scored is not (self.dynamic_score_delta > 0):
            raise ValueError("dynamic_evidence_scored must match a positive score delta")
        if self.analysis_complete and any(
            item.required and not item.analysis_complete for item in self.scenario_outcomes
        ):
            raise ValueError("required incomplete scenarios make Skill analysis incomplete")
        if self.execution_mode is SkillExecutionMode.COMMAND_IMPACT:
            if self.proof_mode not in {
                SkillProofMode.COMMAND_IMPACT_SIMULATION,
                SkillProofMode.COMMAND_GRAPH_EXECUTION,
            }:
                raise ValueError("command-impact results require a command proof mode")
            if self.status == "completed" and self.command_impact is None:
                raise ValueError("completed command-impact results require an impact summary")
        return self
