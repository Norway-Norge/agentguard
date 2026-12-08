"""M00 pipeline planning without executing unimplemented child modules."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.common.contracts import ExecutionPlan, ModuleFailure, TraceContext
from agentshield.agentguard.security_pipeline.common.dependencies import (
    DATA_CONTRACTS,
    PIPELINES,
    validate_architecture,
)
from agentshield.agentguard.security_pipeline.common.enums import ModuleId, TargetType


class ArchitectureError(RuntimeError):
    """Raised when a plans-v2 pipeline violates the frozen architecture."""


class PipelinePlanner:
    """Build deterministic plans from the M00 registry."""

    def __init__(self) -> None:
        report = validate_architecture()
        if not report.is_valid:
            details = "; ".join(f"{issue.code}: {issue.message}" for issue in report.issues)
            raise ArchitectureError(details)

    def plan(
        self,
        *,
        target_type: TargetType,
        target_hash: str,
        rule_version: str,
        include_optional: bool = False,
    ) -> ExecutionPlan:
        pipeline = next(item for item in PIPELINES if item.target_type is target_type)
        return ExecutionPlan(
            target_type=target_type,
            stages=pipeline.materialized_stages(include_optional=include_optional),
            optional_stages=pipeline.optional_stages,
            trace_context=TraceContext(
                target_hash=target_hash,
                rule_version=rule_version,
                calculation_trace=(
                    f"target_hash={target_hash}",
                    f"rule_version={rule_version}",
                    f"optional_stages={'enabled' if include_optional else 'disabled'}",
                ),
            ),
            contract_versions={
                contract.name: contract.contract_version for contract in DATA_CONTRACTS
            },
        )

    @staticmethod
    def locate_failure(
        *,
        module_id: ModuleId,
        step: str,
        reason_code: str,
        interface: str | None = None,
        rule_id: str | None = None,
    ) -> ModuleFailure:
        return ModuleFailure(
            module_id=module_id,
            step=step,
            reason_code=reason_code,
            interface=interface,
            rule_id=rule_id,
        )
