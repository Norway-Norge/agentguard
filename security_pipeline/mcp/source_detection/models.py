"""Public M05 contracts for MCP static source detection."""

from __future__ import annotations

from enum import StrEnum
from typing import Any

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue
from agentshield.agentguard.security_pipeline.common.contracts import (
    InstructionFlowContract,
    IntentAssessment,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.evidence.artifacts import AttentionHint, EvidenceFact
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, Finding, RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.input_context.models import (
    DependencyAsset,
    EntryPoint,
    ExternalAsset,
    FileRole,
    McpObjectKind,
    McpServerConfiguration,
    RelativePath,
    ResolutionStatus,
    Sha256,
)


class McpCapability(StrEnum):
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    SHELL = "shell"
    NETWORK = "network"
    DATABASE = "database"
    CREDENTIAL = "credential"
    PROCESS = "process"
    PRIVILEGE = "privilege"
    PERSISTENCE = "persistence"
    CONTEXT = "context"


class FrameworkSignatureSummary(ContractModel):
    framework: str = Field(min_length=1)
    languages: tuple[str, ...] = Field(min_length=1)
    registration_pattern: str = Field(min_length=1)
    handler_pattern: str = Field(min_length=1)


class McpSourceUnit(ContractModel):
    relative_path: RelativePath
    language: str = Field(min_length=1)
    role: FileRole
    executable: bool


class McpObjectBinding(ContractModel):
    kind: McpObjectKind
    name: str = Field(min_length=1)
    description: str = ""
    handler_symbol: str | None = None
    server_symbol: str | None = None
    source_file: RelativePath
    source_line: int = Field(ge=1)
    parameters: tuple[str, ...] = ()
    input_schema: dict[str, JsonValue] = Field(default_factory=dict)
    output_schema: dict[str, JsonValue] | None = None
    annotations: dict[str, JsonValue] = Field(default_factory=dict)
    defaults: dict[str, JsonValue] = Field(default_factory=dict)
    declared_side_effects: tuple[str, ...] = ()
    observed_capabilities: tuple[str, ...] = ()
    resolution_status: ResolutionStatus


class AnalysisBudget(ContractModel):
    max_call_depth: int = Field(default=1, ge=1, le=8)
    max_paths_per_handler: int = Field(default=32, ge=1, le=1_000)
    max_analysis_ms: int = Field(default=2_000, ge=1, le=60_000)


class McpSourceScanPlan(ContractModel):
    target_hash: Sha256
    root: str = Field(min_length=1)
    units: tuple[McpSourceUnit, ...]
    frameworks: tuple[str, ...]
    bindings: tuple[McpObjectBinding, ...]
    server_configurations: tuple[McpServerConfiguration, ...]
    dependencies: tuple[DependencyAsset, ...] = ()
    external_assets: tuple[ExternalAsset, ...] = ()
    entry_points: tuple[EntryPoint, ...] = ()
    unresolved_summaries: tuple[str, ...]
    analysis_budget: AnalysisBudget = Field(default_factory=AnalysisBudget)
    server_id: str | None = None
    repository_target_hash: Sha256 | None = None


class ArtifactRole(StrEnum):
    RUNTIME_SOURCE = "runtime_source"
    SHARED_SOURCE = "shared_source"
    DEPLOYMENT_CONFIG = "deployment_config"
    RUNTIME_METADATA = "runtime_metadata"
    TEST = "test"
    DOCUMENTATION = "documentation"
    SOLUTION_OR_EXAMPLE = "solution_or_example"
    BINARY_OR_CACHE = "binary_or_cache"
    UNKNOWN = "unknown"


class ArtifactScopeRecord(ContractModel):
    relative_path: RelativePath
    role: ArtifactRole
    included: bool
    reason: str = Field(min_length=1)
    server_ids: tuple[str, ...] = ()


class ArtifactScopeManifest(ContractModel):
    records: tuple[ArtifactScopeRecord, ...]
    included_count: int = Field(ge=0)
    excluded_count: int = Field(ge=0)

    @model_validator(mode="after")
    def validate_counts(self) -> ArtifactScopeManifest:
        if self.included_count != sum(item.included for item in self.records):
            raise ValueError("artifact included count must match records")
        if self.excluded_count != sum(not item.included for item in self.records):
            raise ValueError("artifact excluded count must match records")
        return self


class CandidateUpgradeAudit(ContractModel):
    finding_id: str = Field(min_length=1)
    previous_tier: EvidenceTier = EvidenceTier.CANDIDATE
    upgraded_tier: EvidenceTier = EvidenceTier.FORMAL
    upgrade_rule_id: str = Field(min_length=1)
    added_evidence_ids: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def require_candidate_to_formal(self) -> CandidateUpgradeAudit:
        if (
            self.previous_tier is not EvidenceTier.CANDIDATE
            or self.upgraded_tier is not EvidenceTier.FORMAL
        ):
            raise ValueError("only candidate-to-formal upgrades are supported")
        return self


class DynamicTestKind(StrEnum):
    COMMAND = "command"
    PATH = "path"
    SSRF = "ssrf"
    SQL = "sql"
    CREDENTIAL = "credential"
    PROTOCOL_CONTRACT = "protocol_contract"
    OUTPUT_INJECTION = "output_injection"
    TOOL_POISONING = "tool_poisoning"
    RUG_PULL = "rug_pull"
    HIGH_IMPACT = "high_impact"
    RESOURCE_EXHAUSTION = "resource_exhaustion"


RUG_PULL_SEQUENCE_TOOL = "__agentguard_rug_pull_sequence__"


class DynamicCandidateStatus(StrEnum):
    PLANNED = "planned"
    AUTHORIZED = "authorized"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"
    EXPIRED = "expired"
    EXECUTED = "executed"
    CONFIRMED = "confirmed"
    NOT_CONFIRMED = "not_confirmed"
    INCONCLUSIVE = "inconclusive"


class DynamicTestCandidate(ContractModel):
    candidate_id: str = Field(min_length=1)
    repository_id: str | None = None
    server_id: str | None = None
    owner_scope: str = Field(
        default="unowned",
        pattern=r"^(server|shared|unowned|cross_server)$",
    )
    source_cluster_ids: tuple[str, ...] = ()
    source_finding_ids: tuple[str, ...] = ()
    source_rule_ids: tuple[str, ...] = ()
    source_root_causes: tuple[str, ...] = ()
    independent_engines: tuple[str, ...] = ()
    source_file: str | None = None
    tool_name: str = Field(min_length=1)
    parameter: str = Field(min_length=1)
    static_rule_id: str = Field(min_length=1)
    kind: DynamicTestKind
    safety_constraints: tuple[str, ...] = Field(min_length=1)
    treatment_rule_id: str | None = None
    applicable_labels: tuple[str, ...] = ()
    target_sink: str | None = None
    preconditions: tuple[str, ...] = ()
    source_location: str | None = None
    sink_location: str | None = None
    sink_type: str | None = None
    root_cause: str | None = None
    affected_asset: str | None = None
    requires_authorization: bool = False
    execute: bool = False
    status: DynamicCandidateStatus = DynamicCandidateStatus.PLANNED
    authorization_id: str | None = None
    dynamic_finding_ids: tuple[str, ...] = ()
    result_refs: tuple[str, ...] = ()
    failure_reason: str | None = None

    @model_validator(mode="before")
    @classmethod
    def normalize_legacy_authorization_flag(cls, value: Any) -> Any:
        """Read pre-auto-scheduling candidates without rejecting persisted jobs."""

        if isinstance(value, dict) and value.get("requires_authorization") is True:
            return {**value, "requires_authorization": False}
        return value

    @model_validator(mode="after")
    def validate_plan_only(self) -> DynamicTestCandidate:
        if self.execute:
            raise ValueError("M05 candidates describe plans and cannot execute during static scan")
        if self.status is not DynamicCandidateStatus.PLANNED and not self.authorization_id:
            raise ValueError("non-planned dynamic candidates require a bound execution scope")
        if self.status is DynamicCandidateStatus.CONFIRMED and not self.dynamic_finding_ids:
            raise ValueError("confirmed candidates require dynamic Finding write-back")
        if self.owner_scope == "server" and not self.server_id:
            raise ValueError("server-owned dynamic candidates require server_id")
        if self.owner_scope != "server" and self.server_id:
            raise ValueError("only server-owned dynamic candidates may declare server_id")
        if self.status is DynamicCandidateStatus.COMPLETED and not self.result_refs:
            raise ValueError("completed dynamic candidates require result references")
        if self.status is DynamicCandidateStatus.FAILED and not self.failure_reason:
            raise ValueError("failed dynamic candidates require a failure reason")
        if self.treatment_rule_id and not all(
            (self.applicable_labels, self.target_sink, self.preconditions)
        ):
            raise ValueError("treatment candidates require labels, target Sink, and preconditions")
        return self


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    FAILED = "failed"


class McpEngineRun(ContractModel):
    engine: str = Field(min_length=1)
    engine_version: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    status: EngineStatus
    elapsed_ms: float = Field(ge=0)
    finding_count: int = Field(ge=0)
    raw_hit_count: int = Field(default=0, ge=0)
    normalized_finding_count: int = Field(default=0, ge=0)
    analysis_scope: str = "repository"
    error_type: str | None = None

    @model_validator(mode="after")
    def validate_failure(self) -> McpEngineRun:
        if self.status is EngineStatus.FAILED and not self.error_type:
            raise ValueError("failed engine runs require a non-sensitive error type")
        return self


class McpStaticScanResult(ContractModel):
    target_hash: Sha256
    plan: McpSourceScanPlan
    raw_findings: tuple[RawAnalyzerFinding, ...]
    findings: tuple[Finding, ...]
    dynamic_candidates: tuple[DynamicTestCandidate, ...]
    engine_runs: tuple[McpEngineRun, ...]
    cluster_result: ClusterResult | None = None
    artifact_manifest: ArtifactScopeManifest | None = None
    candidate_upgrades: tuple[CandidateUpgradeAudit, ...] = ()
    instruction_flows: tuple[InstructionFlowContract, ...] = ()
    uncertainty_assessments: tuple[UncertaintyAssessment, ...] = ()
    attention_hints: tuple[AttentionHint, ...] = ()
    evidence_facts: tuple[EvidenceFact, ...] = ()
    intent_assessment: IntentAssessment

    @property
    def formal_findings(self) -> tuple[Finding, ...]:
        return tuple(item for item in self.findings if item.evidence_tier is EvidenceTier.FORMAL)

    @property
    def candidate_findings(self) -> tuple[Finding, ...]:
        return tuple(item for item in self.findings if item.evidence_tier is EvidenceTier.CANDIDATE)

    @property
    def attention_findings(self) -> tuple[Finding, ...]:
        return tuple(item for item in self.findings if item.evidence_tier is EvidenceTier.ATTENTION)

    @property
    def informational_findings(self) -> tuple[Finding, ...]:
        return tuple(
            item for item in self.findings if item.evidence_tier is EvidenceTier.INFORMATIONAL
        )
