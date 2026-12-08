"""Public contracts for M03 Skill static analysis."""

from __future__ import annotations

from enum import StrEnum

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.common.contracts import (
    InstructionFlowContract,
    IntentAssessment,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.common.enums import IntentDisposition
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, Finding, RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.input_context.models import (
    CapabilityObservation,
    DependencyAsset,
    EntryPoint,
    ExternalAsset,
    FileRole,
    RelativePath,
    Sha256,
)


class ThreatCategory(StrEnum):
    INSTRUCTION_HIJACK = "S01"
    EXFILTRATION = "S02"
    REMOTE_EXECUTION = "S03"
    PRIVILEGE_ABUSE = "S04"
    PERSISTENCE = "S05"
    SUPPLY_CHAIN = "S06"
    TOOL_ABUSE = "S07"


class ReachabilityKind(StrEnum):
    AUTO_TRIGGERED = "auto_triggered"
    USER_INVOKED = "user_invoked"
    SUPPORTING = "supporting"
    NON_EXECUTABLE = "non_executable"
    UNREACHABLE = "unreachable"
    UNKNOWN = "unknown"


class ScanUnit(ContractModel):
    relative_path: RelativePath
    language: str = Field(min_length=1)
    role: FileRole
    executable: bool
    reachability: ReachabilityKind
    auto_triggered: bool
    context_coefficient: float = Field(ge=0.0, le=1.0)


class EntryEdge(ContractModel):
    source: str = Field(min_length=1)
    destination: str = Field(min_length=1)
    relation: str = Field(min_length=1)
    auto_triggered: bool


class SkillScanPlan(ContractModel):
    target_hash: Sha256
    manifest_path: RelativePath
    units: tuple[ScanUnit, ...]
    entry_points: tuple[EntryPoint, ...]
    entry_graph: tuple[EntryEdge, ...]
    dependencies: tuple[DependencyAsset, ...]
    external_assets: tuple[ExternalAsset, ...]
    sensitive_assets: tuple[str, ...]
    declared_permissions: tuple[str, ...]
    allowed_tools: tuple[str, ...]
    observed_capabilities: tuple[str, ...]
    capability_observations: tuple[CapabilityObservation, ...] = ()


class EngineStatus(StrEnum):
    COMPLETED = "completed"
    SKIPPED = "skipped"
    FAILED = "failed"


class EngineRun(ContractModel):
    engine: str = Field(min_length=1)
    engine_version: str = Field(min_length=1)
    rule_version: str = Field(min_length=1)
    status: EngineStatus
    elapsed_ms: float = Field(ge=0.0)
    finding_count: int = Field(ge=0)
    skipped_reason: str | None = None
    error_type: str | None = None
    complete_flow_count: int = Field(default=0, ge=0)
    partial_flow_count: int = Field(default=0, ge=0)
    uncertainty_count: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def validate_status_details(self) -> EngineRun:
        if self.status is EngineStatus.SKIPPED and not self.skipped_reason:
            raise ValueError("skipped engine runs require a reason")
        if self.status is EngineStatus.FAILED and not self.error_type:
            raise ValueError("failed engine runs require a non-sensitive error type")
        return self


class SkillScanResult(ContractModel):
    target_hash: Sha256
    plan: SkillScanPlan
    raw_findings: tuple[RawAnalyzerFinding, ...]
    findings: tuple[Finding, ...]
    engine_runs: tuple[EngineRun, ...]
    cluster_result: ClusterResult | None = None
    instruction_flows: tuple[InstructionFlowContract, ...] = ()
    uncertainty_assessments: tuple[UncertaintyAssessment, ...] = ()
    semantic_disposition: IntentDisposition = IntentDisposition.NO_RELEVANT_RISK_DETECTED
    # Compatibility projection of the global assessment. Gate callers must use
    # semantic_disposition so the two scopes cannot be confused.
    intent_disposition: IntentDisposition = IntentDisposition.NO_RELEVANT_RISK_DETECTED
    intent_assessment: IntentAssessment
