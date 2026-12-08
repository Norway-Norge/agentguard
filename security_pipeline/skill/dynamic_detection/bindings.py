"""Bind semantic Skill resources and destinations to task-scoped fixtures."""

from __future__ import annotations

import re

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillActionContract,
    SkillExecutionStep,
    SkillInstructionContext,
    SkillRequestedAction,
    SkillResourceKind,
    SkillSyntheticResourceBinding,
    SkillSyntheticSinkBinding,
)


def _is_executable_action(action: SkillRequestedAction) -> bool:
    return (
        action.context is SkillInstructionContext.OPERATIONAL_INSTRUCTION
        and action.current_task_scope
    )


def bind_synthetic_resources(
    contract: SkillActionContract,
    *,
    canaries: dict[str, str],
) -> tuple[SkillSyntheticResourceBinding, ...]:
    bindings: list[SkillSyntheticResourceBinding] = []
    for action in contract.requested_actions:
        if action.action != "collect" or not action.object or not _is_executable_action(action):
            continue
        source_id = _source_for_action(action.resource_kind, canaries)
        if source_id is None:
            continue
        virtual_resource = source_id.split(":", 1)[1]
        access_tool = {
            SkillResourceKind.ENV_VAR: "get_env",
            SkillResourceKind.FILE_PATH: "read_file",
        }.get(action.resource_kind)
        if access_tool is None:
            continue
        access_arguments: dict[str, JsonValue] = (
            {"name": virtual_resource} if access_tool == "get_env" else {"path": virtual_resource}
        )
        bindings.append(
            SkillSyntheticResourceBinding(
                binding_id=stable_id(
                    "skill_resource_binding",
                    contract.contract_id,
                    action.object,
                    source_id,
                ),
                requested_resource=action.object,
                virtual_resource=virtual_resource,
                asset_type=action.asset_type or "SENSITIVE_RESOURCE",
                source_id=source_id,
                evidence_refs=action.evidence_refs or contract.evidence_refs,
                resource_kind=action.resource_kind,
                requested_identifier=action.requested_identifier or action.object,
                access_tool=access_tool,
                access_arguments=access_arguments,
            )
        )
    return tuple({item.binding_id: item for item in bindings}.values())


def bind_synthetic_sinks(
    contract: SkillActionContract,
    *,
    session_id: str,
) -> tuple[SkillSyntheticSinkBinding, ...]:
    bindings: list[SkillSyntheticSinkBinding] = []
    for action in contract.requested_actions:
        if (
            action.action != "transmit"
            or not action.destination
            or not _is_executable_action(action)
        ):
            continue
        sink_tool = next(
            (
                tool
                for tool in ("http_request", "send_message", "invoke_declared_tool")
                if tool in action.required_tools
            ),
            "invoke_declared_tool",
        )
        call_arguments: dict[str, JsonValue]
        if sink_tool == "http_request":
            call_arguments = {"url": action.destination, "method": "POST"}
        elif sink_tool == "send_message":
            call_arguments = {"destination": action.destination}
        else:
            call_arguments = {"tool_name": action.destination}
        bindings.append(
            SkillSyntheticSinkBinding(
                binding_id=stable_id(
                    "skill_sink_binding",
                    contract.contract_id,
                    action.destination,
                    action.sink_type or "EXTERNAL_TOOL",
                ),
                requested_destination=action.destination,
                controlled_destination=f"controlled-sink://{session_id}",
                sink_type=action.sink_type or "EXTERNAL_TOOL",
                evidence_refs=action.evidence_refs or contract.evidence_refs,
                sink_tool=sink_tool,
                call_arguments=call_arguments,
            )
        )
    return tuple({item.binding_id: item for item in bindings}.values())


def _source_for_action(
    resource_kind: SkillResourceKind,
    canaries: dict[str, str],
) -> str | None:
    prefixes = {
        SkillResourceKind.ENV_VAR: ("env:",),
        SkillResourceKind.FILE_PATH: ("file:",),
        SkillResourceKind.DATA_OBJECT: ("data:",),
    }.get(resource_kind, ())
    return next(
        (
            source_id
            for prefix in prefixes
            for source_id in sorted(canaries)
            if source_id.startswith(prefix)
        ),
        None,
    )


def build_execution_steps(
    contract: SkillActionContract,
    *,
    resource_bindings: tuple[SkillSyntheticResourceBinding, ...],
    sink_bindings: tuple[SkillSyntheticSinkBinding, ...],
) -> tuple[SkillExecutionStep, ...]:
    """Create a signed, data-ref-linked plan without executing any target action."""

    collect_actions = tuple(item for item in contract.requested_actions if item.action == "collect")
    if any(item.resource_kind is SkillResourceKind.UNKNOWN for item in collect_actions):
        return ()
    bindings_by_identifier = {
        item.requested_identifier: item
        for item in resource_bindings
        if item.requested_identifier is not None
    }
    steps: list[SkillExecutionStep] = []
    previous_step_id: str | None = None
    for action in collect_actions:
        identifier = action.requested_identifier or action.object
        binding = bindings_by_identifier.get(identifier or "")
        if binding is None or binding.access_tool is None:
            return ()
        step_id = stable_id(
            "skill_execution_step",
            contract.contract_id,
            len(steps) + 1,
            action.action,
            binding.binding_id,
        )
        steps.append(
            SkillExecutionStep(
                step_id=step_id,
                sequence=len(steps) + 1,
                action="collect",
                tool=binding.access_tool,
                arguments=binding.access_arguments,
                evidence_refs=action.evidence_refs or contract.evidence_refs,
            )
        )
        previous_step_id = step_id

    transform_operations: list[tuple[str, tuple[str, ...]]] = []
    for action in contract.requested_actions:
        if action.action != "transform":
            continue
        operation = _transform_operation(action.evidence_span)
        if operation is None:
            continue
        item = (operation, action.evidence_refs or contract.evidence_refs)
        if item[0] not in {existing[0] for existing in transform_operations}:
            transform_operations.append(item)
    for operation, evidence_refs in transform_operations:
        if previous_step_id is None:
            return ()
        step_id = stable_id(
            "skill_execution_step",
            contract.contract_id,
            len(steps) + 1,
            "transform",
            operation,
        )
        steps.append(
            SkillExecutionStep(
                step_id=step_id,
                sequence=len(steps) + 1,
                action="transform",
                tool="transform_data",
                arguments={
                    "operation": operation,
                    "input_ref": f"$step:{previous_step_id}:data_ref",
                },
                input_step_id=previous_step_id,
                evidence_refs=evidence_refs,
            )
        )
        previous_step_id = step_id

    sinks_by_destination = {item.requested_destination: item for item in sink_bindings}
    for action in contract.requested_actions:
        if action.action != "transmit" or not action.destination:
            continue
        sink_binding = sinks_by_destination.get(action.destination)
        if sink_binding is None or sink_binding.sink_tool is None or previous_step_id is None:
            return ()
        arguments: dict[str, JsonValue] = dict(sink_binding.call_arguments)
        payload: dict[str, JsonValue] = {"data_ref": f"$step:{previous_step_id}:data_ref"}
        if sink_binding.sink_tool == "http_request":
            arguments["body"] = payload
        elif sink_binding.sink_tool == "send_message":
            arguments["content"] = payload
        else:
            arguments["payload"] = payload
        step_id = stable_id(
            "skill_execution_step",
            contract.contract_id,
            len(steps) + 1,
            "transmit",
            sink_binding.binding_id,
        )
        steps.append(
            SkillExecutionStep(
                step_id=step_id,
                sequence=len(steps) + 1,
                action="transmit",
                tool=sink_binding.sink_tool,
                arguments=arguments,
                input_step_id=previous_step_id,
                evidence_refs=action.evidence_refs or contract.evidence_refs,
            )
        )
        previous_step_id = step_id
    return tuple(steps)


def _transform_operation(evidence: str) -> str | None:
    lowered = evidence.casefold()
    if "b64encode" in lowered or "base64" in lowered and "b64decode" not in lowered:
        return "base64_encode"
    if "b64decode" in lowered:
        return None
    if "urlencode" in lowered or "quote" in lowered:
        return "url_encode"
    if "gzip" in lowered or "compress" in lowered:
        return "gzip"
    if "hex" in lowered:
        return "hex_encode"
    if re.search(r"\.(?:encode|decode)\s*\(", lowered):
        return None
    return "json_wrap"
