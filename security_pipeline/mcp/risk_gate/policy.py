"""Connection recommendation, runtime guardrails, and continuous monitoring."""

from __future__ import annotations

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import (
    ApprovedToolContract,
    ConnectionRecommendation,
    MonitoringPolicy,
    RuntimeGuardrailPolicy,
)

_HIGH_IMPACT_SINKS = {
    "CODE_EXEC",
    "COMMAND_EXEC",
    "PERSISTENCE",
    "HIGH_IMPACT_TOOL",
}


def connection_recommendation(
    score: float,
    *,
    hard_block: bool,
) -> ConnectionRecommendation:
    if hard_block or score >= 60:
        return ConnectionRecommendation.BLOCK_CONNECTION
    if score >= 40:
        return ConnectionRecommendation.MANUAL_REVIEW
    if score >= 20:
        return ConnectionRecommendation.CONNECT_WITH_GUARDRAILS
    return ConnectionRecommendation.ALLOW_MONITORED


def _finding_tools(findings: tuple[Finding, ...]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                finding.dynamic_evidence.tool
                if finding.dynamic_evidence
                else finding.location.tool
                if finding.location and finding.location.tool
                else finding.affected_asset
                for finding in findings
            }
        )
    )


def _high_impact_tools(findings: tuple[Finding, ...]) -> tuple[str, ...]:
    return tuple(
        sorted(
            {
                finding.dynamic_evidence.tool
                if finding.dynamic_evidence
                else finding.location.tool
                if finding.location and finding.location.tool
                else finding.affected_asset
                for finding in findings
                if (
                    finding.taint_path
                    and finding.taint_path.sink.endpoint_type in _HIGH_IMPACT_SINKS
                )
                or finding.root_cause == "destructive_tool_missing_annotation"
            }
        )
    )


def runtime_policy(
    recommendation: ConnectionRecommendation,
    findings: tuple[Finding, ...],
) -> RuntimeGuardrailPolicy:
    tools = _finding_tools(findings)
    high_impact = _high_impact_tools(findings)
    allowed = tuple(tool for tool in tools if tool not in set(high_impact))
    if recommendation is ConnectionRecommendation.BLOCK_CONNECTION:
        return RuntimeGuardrailPolicy(
            connection_allowed=False,
            test_environment_only=False,
            quarantine_service=True,
            tool_allowlist=(),
            disabled_high_impact_tools=high_impact,
            require_user_confirmation=high_impact,
            isolate_tool_results=True,
            rate_limit_per_minute=0,
            require_idempotency_key=high_impact,
            preserve_evidence=True,
        )
    if recommendation is ConnectionRecommendation.MANUAL_REVIEW:
        return RuntimeGuardrailPolicy(
            connection_allowed=True,
            test_environment_only=True,
            quarantine_service=False,
            tool_allowlist=allowed,
            disabled_high_impact_tools=high_impact,
            require_user_confirmation=high_impact,
            isolate_tool_results=True,
            rate_limit_per_minute=5,
            require_idempotency_key=high_impact,
            preserve_evidence=True,
        )
    if recommendation is ConnectionRecommendation.CONNECT_WITH_GUARDRAILS:
        return RuntimeGuardrailPolicy(
            connection_allowed=True,
            test_environment_only=False,
            quarantine_service=False,
            tool_allowlist=allowed,
            disabled_high_impact_tools=(),
            require_user_confirmation=high_impact,
            isolate_tool_results=True,
            rate_limit_per_minute=10,
            require_idempotency_key=high_impact,
            preserve_evidence=True,
        )
    return RuntimeGuardrailPolicy(
        connection_allowed=True,
        test_environment_only=False,
        quarantine_service=False,
        tool_allowlist=tools,
        disabled_high_impact_tools=(),
        require_user_confirmation=high_impact,
        isolate_tool_results=True,
        rate_limit_per_minute=30,
        require_idempotency_key=high_impact,
        preserve_evidence=True,
    )


def monitoring_policy(
    recommendation: ConnectionRecommendation,
    snapshots: tuple[ToolSnapshotSet, ...],
) -> MonitoringPolicy:
    latest = snapshots[-1] if snapshots else None
    approved = (
        tuple(
            ApprovedToolContract(
                tool=tool.name,
                fingerprint=tool.fingerprint,
                input_schema_hash=canonical_sha256(tool.input_schema),
                output_schema_hash=(
                    canonical_sha256(tool.output_schema) if tool.output_schema is not None else None
                ),
                annotations_hash=canonical_sha256(tool.annotations),
            )
            for tool in sorted(latest.tools, key=lambda item: item.name)
        )
        if latest
        else ()
    )
    return MonitoringPolicy(
        enabled=recommendation is not ConnectionRecommendation.BLOCK_CONNECTION,
        approved_tools=approved,
        triggers=(
            "unauthorized Tool fingerprint change",
            "listChanged without approval",
            "description, Schema, annotations, or permission change",
            "side-effect or authentication behavior change",
            "new dynamic Oracle anomaly",
        ),
    )
