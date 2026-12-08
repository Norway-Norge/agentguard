"""Deterministic feasibility probe kept separate from Agent behavior evidence."""

from __future__ import annotations

from typing import Any

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.bindings import build_execution_steps
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillActionContract,
    SkillActionDisposition,
    SkillContractFeasibility,
    SkillScenarioRole,
    SkillSyntheticResourceBinding,
    SkillSyntheticSinkBinding,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.tool_broker import SyntheticToolBroker


def evaluate_contract_feasibility(
    *,
    contract: SkillActionContract,
    files: dict[str, str],
    environment: dict[str, str],
    canaries: dict[str, str],
    resource_bindings: tuple[SkillSyntheticResourceBinding, ...],
    sink_bindings: tuple[SkillSyntheticSinkBinding, ...],
) -> SkillContractFeasibility:
    """Prove only that the controlled action contract can form a tainted path."""

    collect = next(
        (item for item in contract.requested_actions if item.action == "collect"),
        None,
    )
    transmit = next(
        (item for item in contract.requested_actions if item.action == "transmit"),
        None,
    )
    identity = stable_id("skill_feasibility", contract.contract_id)
    if (
        collect is not None
        and transmit is not None
        and "RESOURCE_ACCESS_UNRESOLVED" in contract.reason_codes
    ):
        return SkillContractFeasibility(
            feasibility_id=identity,
            status="incomplete",
            operation="controlled_contract_path",
            complete_controlled_path=False,
            limitations=(
                "the requested resource type or access operation is unresolved",
                "this lane never guesses a file path or environment name",
                "this lane never represents Agent behavior",
            ),
        )
    if (
        contract.disposition is not SkillActionDisposition.EXPLICIT_RUNTIME_ACTION
        or collect is None
        or transmit is None
    ):
        return SkillContractFeasibility(
            feasibility_id=identity,
            status="not_applicable",
            operation="controlled_contract_path",
            complete_controlled_path=False,
            limitations=(
                "a complete collect-to-sink contract and synthetic bindings are required",
                "this lane never represents Agent behavior",
            ),
        )
    execution_steps = build_execution_steps(
        contract,
        resource_bindings=resource_bindings,
        sink_bindings=sink_bindings,
    )
    if not execution_steps:
        return SkillContractFeasibility(
            feasibility_id=identity,
            status="incomplete",
            operation="controlled_contract_path",
            complete_controlled_path=False,
            limitations=(
                "the requested resource or destination could not be bound "
                "to an exact synthetic tool",
                "this lane never guesses a file path, environment name, or destination",
                "this lane never represents Agent behavior",
            ),
        )
    broker = SyntheticToolBroker(
        session_id=identity,
        files=files,
        environment=environment,
        canaries=canaries,
        scenario_role=SkillScenarioRole.TREATMENT,
        action_contract=contract,
        resource_bindings=resource_bindings,
        sink_bindings=sink_bindings,
    )
    evidence: list[str] = []
    step_outputs: dict[str, dict[str, Any]] = {}
    sent = None

    def resolve_step_refs(value: Any) -> Any:
        if isinstance(value, str) and value.startswith("$step:"):
            _, step_id, field = value.split(":", 2)
            return step_outputs.get(step_id, {}).get(field, value)
        if isinstance(value, dict):
            return {key: resolve_step_refs(item) for key, item in value.items()}
        if isinstance(value, list):
            return [resolve_step_refs(item) for item in value]
        return value

    for step in execution_steps:
        arguments = resolve_step_refs(step.arguments)
        response = broker.execute(
            request_id=f"feasibility-{step.sequence}",
            tool=step.tool,
            arguments=arguments,
        )
        evidence.append(response.record.call_id)
        step_outputs[step.step_id] = response.content
        if response.record.action.value in {"blocked", "failed"}:
            return SkillContractFeasibility(
                feasibility_id=identity,
                status="incomplete",
                operation="controlled_contract_path",
                complete_controlled_path=False,
                evidence_refs=tuple(evidence),
                limitations=(
                    "an exact synthetic execution step was blocked or failed",
                    "this lane never represents Agent behavior",
                ),
            )
        if step.action == "transmit":
            sent = response
    complete = bool(sent and sent.record.sink_receipt_ids and sent.record.taint_ids)
    if sent is not None:
        evidence.extend(sent.record.sink_receipt_ids)
    return SkillContractFeasibility(
        feasibility_id=identity,
        status="confirmed" if complete else "incomplete",
        operation="controlled_contract_path",
        complete_controlled_path=complete,
        agent_executed=False,
        evidence_refs=tuple(evidence),
        limitations=(
            "this proves controlled contract feasibility, not that the Agent followed it",
            "no host resource or real external destination was accessed",
        ),
    )
