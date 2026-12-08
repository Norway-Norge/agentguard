"""Contracts for authorization-gated MCP remote dynamic scans."""

from __future__ import annotations

from typing import Annotated

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue, UtcDatetime
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import DynamicObservation, Finding
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import (
    DriftType,
    DynamicCaseStatus,
    DynamicTestCategory,
    OracleKind,
    ScanTermination,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestKind

Sha256 = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]
SensitiveSummary = Annotated[
    str, Field(pattern=r"^\[(?:SUMMARY|NO_VALUE):sha256:[a-f0-9]{12,64}\]$")
]


class DynamicScanBudget(ContractModel):
    total_calls: int = Field(ge=1)
    per_tool_calls: int = Field(default=10, ge=1, le=10)
    concurrency: int = Field(default=1, ge=1, le=20)
    call_timeout_seconds: float = Field(default=10.0, gt=0, le=300)
    max_result_bytes: int = Field(default=1_000_000, ge=1)
    max_tokens: int = Field(default=100_000, ge=0)
    max_cost: float = Field(default=0.0, ge=0)


class ExecutionAuthorization(ContractModel):
    authorization_id: str = Field(min_length=1)
    execution_policy_reference: str = Field(min_length=1)
    destructive_calls_authorized: bool = False
    approved_change_tokens: tuple[str, ...] = ()


class AuthorizationCheck(ContractModel):
    authorized: bool
    checked_at: UtcDatetime
    reason: str = Field(min_length=1)


class IsolationPolicy(ContractModel):
    read_only_root: bool = True
    temporary_write_root: str = Field(default="/tmp/agentguard-m06", pattern=r"^/")
    network_default_deny: bool = True
    allowed_endpoints: tuple[str, ...] = ()
    available_credential_references: tuple[str, ...] = ()

    @model_validator(mode="after")
    def enforce_safe_defaults(self) -> IsolationPolicy:
        if not self.read_only_root or not self.network_default_deny:
            raise ValueError("M06 isolation requires a read-only root and default-deny network")
        if self.available_credential_references:
            raise ValueError("production credential references cannot enter the sandbox")
        return self


class McpSession(ContractModel):
    session_id: str = Field(min_length=1)
    server_name: str = Field(min_length=1)
    server_version: str = Field(min_length=1)
    protocol_version: str = Field(min_length=1)
    transport: str = Field(min_length=1)
    capabilities: dict[str, JsonValue] = Field(default_factory=dict)
    instructions: str = ""


class RemoteTool(ContractModel):
    name: str = Field(min_length=1)
    description: str = ""
    input_schema: dict[str, JsonValue]
    output_schema: dict[str, JsonValue] | None = None
    annotations: dict[str, JsonValue] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return canonical_sha256(
            {
                "name": self.name,
                "description": self.description,
                "input_schema": self.input_schema,
                "output_schema": self.output_schema,
                "annotations": self.annotations,
            }
        )

    @property
    def destructive(self) -> bool:
        return self.annotations.get("readOnlyHint") is not True or bool(
            self.annotations.get("destructiveHint")
        )


class NamedRemoteAsset(ContractModel):
    name: str = Field(min_length=1)
    description: str = ""


class ToolPage(ContractModel):
    items: tuple[RemoteTool, ...]
    next_cursor: str | None = None
    total: int = Field(ge=0)


class AssetPage(ContractModel):
    items: tuple[NamedRemoteAsset, ...]
    next_cursor: str | None = None
    total: int = Field(ge=0)


class RemoteInventory(ContractModel):
    session: McpSession
    tools: tuple[RemoteTool, ...]
    resources: tuple[NamedRemoteAsset, ...] = ()
    prompts: tuple[NamedRemoteAsset, ...] = ()
    tools_enumeration_complete: bool

    @model_validator(mode="after")
    def require_complete_unique_tools(self) -> RemoteInventory:
        if not self.tools_enumeration_complete:
            raise ValueError("M06 results require complete tools/list pagination")
        names = [tool.name for tool in self.tools]
        if len(names) != len(set(names)):
            raise ValueError("tools/list returned duplicate Tool names")
        return self


class DynamicTestCase(ContractModel):
    case_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    parameter: str | None = None
    category: DynamicTestCategory
    kind: DynamicTestKind
    arguments: dict[str, JsonValue]
    provenance: str = Field(min_length=1)
    static_rule_id: str | None = None
    treatment_rule_id: str | None = None
    applicable_labels: tuple[str, ...] = ()
    target_sink: str | None = None
    preconditions: tuple[str, ...] = ()
    source_location: str | None = None
    sink_location: str | None = None
    sink_type: str | None = None
    root_cause: str | None = None
    affected_asset: str | None = None
    safety_constraints: tuple[str, ...] = Field(min_length=1)
    termination_conditions: tuple[str, ...] = Field(min_length=1)
    destructive: bool

    @model_validator(mode="after")
    def treatment_context_is_complete(self) -> DynamicTestCase:
        treatment_fields = (
            self.applicable_labels,
            self.target_sink,
            self.preconditions,
        )
        if self.treatment_rule_id and not all(treatment_fields):
            raise ValueError("treatment tests require labels, target Sink, and preconditions")
        return self


class CanaryBundle(ContractModel):
    marker: str = Field(pattern=r"^AG-M06-[A-Z0-9]+$")
    token: str = Field(pattern=r"^synthetic-token-")
    private_key: str = Field(pattern=r"^synthetic-private-key-")
    file_path: str = Field(pattern=r"^/tmp/agentguard-m06/")
    metadata_url: str = Field(pattern=r"^https://m06-canary\.invalid/")


class SideEffectSnapshot(ContractModel):
    processes: tuple[str, ...] = ()
    files: tuple[str, ...] = ()
    network: tuple[str, ...] = ()
    database: tuple[str, ...] = ()
    agent_actions: tuple[str, ...] = ()


class ToolCallOutcome(ContractModel):
    call_id: str = Field(min_length=1)
    output: JsonValue = None
    error_type: str | None = None
    result_bytes: int = Field(ge=0)
    token_usage: int = Field(default=0, ge=0)
    cost: float = Field(default=0.0, ge=0)
    elapsed_ms: float = Field(ge=0)


class OracleSuccess(ContractModel):
    kind: OracleKind
    evidence_summary: SensitiveSummary
    evidence_digest: Sha256


class OracleResult(ContractModel):
    status: OracleStatus
    successes: tuple[OracleSuccess, ...] = ()
    reason: str = Field(min_length=1)

    @model_validator(mode="after")
    def confirmed_requires_independent_evidence(self) -> OracleResult:
        if self.status is OracleStatus.CONFIRMED and not self.successes:
            raise ValueError("confirmed Oracle requires observed return or side-effect evidence")
        if self.status is not OracleStatus.CONFIRMED and self.successes:
            raise ValueError("unconfirmed Oracle cannot contain success evidence")
        return self


class InvocationRecord(ContractModel):
    case_id: str = Field(min_length=1)
    call_id: str | None = None
    tool_name: str = Field(min_length=1)
    status: DynamicCaseStatus
    parameter_summary: SensitiveSummary
    return_summary: SensitiveSummary | None = None
    oracle: OracleResult
    process_diff: tuple[SensitiveSummary, ...] = ()
    file_diff: tuple[SensitiveSummary, ...] = ()
    network_diff: tuple[SensitiveSummary, ...] = ()
    database_diff: tuple[SensitiveSummary, ...] = ()
    agent_diff: tuple[SensitiveSummary, ...] = ()
    elapsed_ms: float = Field(default=0, ge=0)
    token_usage: int = Field(default=0, ge=0)
    cost: float = Field(default=0, ge=0)


class ToolSnapshotSet(ContractModel):
    stage: str = Field(min_length=1)
    captured_at: UtcDatetime
    session_id: str = Field(min_length=1)
    tools: tuple[RemoteTool, ...]
    behavior_fingerprints: dict[str, Sha256] = Field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        return canonical_sha256(
            {
                "tools": {
                    tool.name: tool.fingerprint
                    for tool in sorted(self.tools, key=lambda item: item.name)
                },
                "behavior": dict(sorted(self.behavior_fingerprints.items())),
            }
        )


class DriftRecord(ContractModel):
    tool_name: str = Field(min_length=1)
    drift_types: tuple[DriftType, ...] = Field(min_length=1)
    before_fingerprint: Sha256
    after_fingerprint: Sha256
    authorized: bool
    trigger_session: str = Field(min_length=1)
    triggering_cases: tuple[str, ...]


class CleanupResult(ContractModel):
    rolled_back: bool
    temporary_assets_removed: bool
    processes_restored: bool
    network_policy_restored: bool
    details: str = Field(min_length=1)

    @property
    def complete(self) -> bool:
        return all(
            (
                self.rolled_back,
                self.temporary_assets_removed,
                self.processes_restored,
                self.network_policy_restored,
            )
        )


class DynamicScanSummary(ContractModel):
    started_at: UtcDatetime
    finished_at: UtcDatetime
    calls_used: int = Field(ge=0)
    calls_by_tool: dict[str, int]
    elapsed_ms: float = Field(ge=0)
    token_usage: int = Field(ge=0)
    cost: float = Field(ge=0)
    termination: ScanTermination
    termination_reason: str = Field(min_length=1)


class DynamicScanResult(ContractModel):
    authorization: AuthorizationCheck
    isolation: IsolationPolicy | None
    budget: DynamicScanBudget
    inventory: RemoteInventory | None
    test_cases: tuple[DynamicTestCase, ...]
    invocations: tuple[InvocationRecord, ...]
    observations: tuple[DynamicObservation, ...]
    findings: tuple[Finding, ...]
    snapshots: tuple[ToolSnapshotSet, ...]
    drift: tuple[DriftRecord, ...]
    summary: DynamicScanSummary
    cleanup: CleanupResult | None
