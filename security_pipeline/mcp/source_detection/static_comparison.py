"""Deterministic Tool metadata comparison between two MCP source plans."""

from __future__ import annotations

from datetime import UTC, datetime

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.drift import detect_drift
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    DriftRecord,
    RemoteTool,
    ToolSnapshotSet,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpSourceScanPlan

_STATIC_CAPTURE_TIME = datetime(2000, 1, 1, tzinfo=UTC)


def source_tool_snapshot(plan: McpSourceScanPlan, *, stage: str) -> ToolSnapshotSet:
    """Convert statically resolved Tool bindings into the canonical snapshot contract."""

    tools: dict[str, RemoteTool] = {}
    for binding in plan.bindings:
        if binding.kind.value != "tool":
            continue
        tool = RemoteTool(
            name=binding.name,
            description=binding.description,
            input_schema=binding.input_schema,
            output_schema=binding.output_schema,
            annotations=binding.annotations,
        )
        previous = tools.get(tool.name)
        if previous is not None and previous != tool:
            raise ValueError(f"conflicting static Tool definitions: {tool.name}")
        tools[tool.name] = tool
    return ToolSnapshotSet(
        stage=stage,
        captured_at=_STATIC_CAPTURE_TIME,
        session_id=stable_id("mcp_static_snapshot", plan.target_hash, stage),
        tools=tuple(tools[name] for name in sorted(tools)),
    )


def compare_source_tool_metadata(
    baseline: McpSourceScanPlan,
    candidate: McpSourceScanPlan,
    *,
    comparison_id: str,
) -> tuple[DriftRecord, ...]:
    """Report unapproved name, description, Schema, and annotation changes."""

    before = source_tool_snapshot(baseline, stage="static_baseline")
    after = source_tool_snapshot(candidate, stage="static_candidate")
    return detect_drift(before, after, triggering_cases=(comparison_id,))
