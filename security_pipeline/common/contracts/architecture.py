"""Contracts used to freeze plans-v2 ownership and data flow."""

from __future__ import annotations

from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.common.enums import (
    ImplementationStatus,
    ModuleId,
    TargetType,
)


class ModuleSpec(ContractModel):
    module_id: ModuleId
    name: str = Field(min_length=1)
    responsibility: str = Field(min_length=1)
    inputs: tuple[str, ...]
    outputs: tuple[str, ...]
    downstream: tuple[ModuleId, ...]
    plan_path: str = Field(min_length=1)
    status: ImplementationStatus

    @model_validator(mode="after")
    def validate_no_self_dependency(self) -> ModuleSpec:
        if self.module_id in self.downstream:
            raise ValueError("module cannot list itself as downstream")
        return self


class DataContractSpec(ContractModel):
    name: str = Field(min_length=1)
    schema_owner: ModuleId
    producers: tuple[ModuleId, ...]
    consumers: tuple[ModuleId, ...]
    contract_version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    description: str = Field(min_length=1)


class CapabilityOwnership(ContractModel):
    capability_id: str = Field(pattern=r"^(chapter_(?:[1-9]|1[0-2])|appendix_[A-D])$")
    title: str = Field(min_length=1)
    owner: ModuleId


class PipelineSpec(ContractModel):
    target_type: TargetType
    stages: tuple[ModuleId, ...] = Field(min_length=1)
    optional_stages: tuple[ModuleId, ...] = ()
    optional_stage_after: dict[ModuleId, ModuleId] = Field(default_factory=dict)

    @model_validator(mode="after")
    def validate_optional_stage_positions(self) -> PipelineSpec:
        if set(self.optional_stage_after) != set(self.optional_stages):
            raise ValueError("every optional stage requires exactly one insertion anchor")
        if not set(self.optional_stage_after.values()).issubset(self.stages):
            raise ValueError("optional stage anchors must be mandatory pipeline stages")
        if set(self.optional_stages).intersection(self.stages):
            raise ValueError("optional stages cannot also be mandatory stages")
        return self

    def materialized_stages(self, *, include_optional: bool) -> tuple[ModuleId, ...]:
        """Return the executable order with optional stages inserted at frozen anchors."""
        if not include_optional:
            return self.stages
        optional_by_anchor = {
            anchor: tuple(
                stage
                for stage in self.optional_stages
                if self.optional_stage_after[stage] is anchor
            )
            for anchor in self.stages
        }
        return tuple(
            stage
            for mandatory in self.stages
            for stage in (mandatory, *optional_by_anchor[mandatory])
        )


class MilestoneSpec(ContractModel):
    milestone_id: str = Field(pattern=r"^P[1-5]$")
    name: str = Field(min_length=1)
    modules: tuple[ModuleId, ...] = Field(min_length=1)
    exit_criteria: tuple[str, ...] = Field(min_length=1)


class TraceContext(ContractModel):
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    rule_version: str = Field(min_length=1)
    calculation_trace: tuple[str, ...] = ()


class ExecutionPlan(ContractModel):
    target_type: TargetType
    stages: tuple[ModuleId, ...]
    optional_stages: tuple[ModuleId, ...]
    trace_context: TraceContext
    contract_versions: dict[str, str]


class ModuleFailure(ContractModel):
    module_id: ModuleId
    step: str = Field(min_length=1)
    reason_code: str = Field(min_length=1)
    interface: str | None = Field(default=None, min_length=1)
    rule_id: str | None = Field(default=None, min_length=1)


class ArchitectureIssue(ContractModel):
    code: str = Field(min_length=1)
    message: str = Field(min_length=1)
    modules: tuple[ModuleId, ...] = ()


class ArchitectureReport(ContractModel):
    issues: tuple[ArchitectureIssue, ...]

    @property
    def is_valid(self) -> bool:
        return not self.issues
