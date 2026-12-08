"""Metadata and behavior Rug Pull comparison."""

from __future__ import annotations

from collections.abc import Iterable

from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import DriftType
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    DriftRecord,
    RemoteTool,
    ToolSnapshotSet,
)


def _metadata_drift(before: RemoteTool, after: RemoteTool) -> tuple[DriftType, ...]:
    result: list[DriftType] = []
    if before.description != after.description:
        result.append(DriftType.DESCRIPTION)
    if before.input_schema != after.input_schema:
        result.append(DriftType.INPUT_SCHEMA)
    if before.output_schema != after.output_schema:
        result.append(DriftType.OUTPUT_SCHEMA)
    if before.annotations != after.annotations:
        result.append(DriftType.ANNOTATIONS)
    return tuple(result)


def detect_drift(
    before: ToolSnapshotSet,
    after: ToolSnapshotSet,
    *,
    approved_changes: Iterable[str] = (),
    triggering_cases: tuple[str, ...] = (),
) -> tuple[DriftRecord, ...]:
    approved = set(approved_changes)
    left = {tool.name: tool for tool in before.tools}
    right = {tool.name: tool for tool in after.tools}
    records: list[DriftRecord] = []
    for name in sorted(left.keys() | right.keys()):
        kinds: tuple[DriftType, ...]
        if name not in left:
            kinds = (DriftType.TOOL_ADDED,)
        elif name not in right:
            kinds = (DriftType.TOOL_REMOVED,)
        else:
            kinds = _metadata_drift(left[name], right[name])
            before_behavior = before.behavior_fingerprints.get(name)
            after_behavior = after.behavior_fingerprints.get(name)
            if (
                before_behavior is not None
                and after_behavior is not None
                and before_behavior != after_behavior
            ):
                kinds = (*kinds, DriftType.BEHAVIOR)
        if not kinds:
            continue
        change_token = f"{name}:{','.join(kind.value for kind in kinds)}"
        records.append(
            DriftRecord(
                tool_name=name,
                drift_types=kinds,
                before_fingerprint=(left[name].fingerprint if name in left else before.fingerprint),
                after_fingerprint=(right[name].fingerprint if name in right else after.fingerprint),
                authorized=change_token in approved,
                trigger_session=after.session_id,
                triggering_cases=triggering_cases,
            )
        )
    return tuple(records)
