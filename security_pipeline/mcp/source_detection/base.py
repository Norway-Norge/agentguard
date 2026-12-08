"""Shared side-effect-free helpers for M05 analyzers."""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine, EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import OriginalLocation, RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    McpObjectBinding,
    McpSourceScanPlan,
    McpSourceUnit,
)

RULE_VERSION = "mcp-source-rules-1.7.0"

_CONTEXT_COEFFICIENT = {
    "production_entry": 0.90,
    "install_or_hook": 1.00,
    "test": 0.50,
    "example": 0.40,
    "documentation": 0.20,
    "manifest": 0.80,
    "configuration": 0.80,
}


def read_unit(root: Path, unit: McpSourceUnit) -> str | None:
    """Read source as text without importing, spawning, or executing it."""

    try:
        return (root / unit.relative_path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def line_excerpt(text: str, line: int, radius: int = 1) -> str:
    lines = text.splitlines()
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def unit_for(plan: McpSourceScanPlan, relative_path: str) -> McpSourceUnit:
    return next(item for item in plan.units if item.relative_path == relative_path)


def binding_for_handler(
    plan: McpSourceScanPlan,
    relative_path: str,
    handler: str,
) -> McpObjectBinding | None:
    return next(
        (
            item
            for item in plan.bindings
            if item.source_file == relative_path and item.handler_symbol == handler
        ),
        None,
    )


def _remediation(root_cause: str) -> str:
    lowered = root_cause.casefold()
    if "command" in lowered or "shell" in lowered:
        return "use a fixed command mapping, argument arrays, and shell disabled"
    if "network" in lowered or "ssrf" in lowered or "target" in lowered:
        return "enforce scheme/host/IP allowlists and revalidate every redirect target"
    if "path" in lowered or "file" in lowered:
        return "resolve canonical paths and require containment within an allowed root"
    if "sql" in lowered:
        return "keep query text fixed and pass values through database parameters"
    if "credential" in lowered or "secret" in lowered:
        return "do not return secrets; apply field-specific masking with audit evidence"
    if "auth" in lowered or "ownership" in lowered:
        return "enforce authentication, scope, and object ownership at the located handler"
    if "origin" in lowered or "transport" in lowered:
        return "require TLS and validate Origin and Host against explicit allowlists"
    if "schema" in lowered or "parameter" in lowered:
        return "add parameter-specific enum, pattern, format, and length boundaries"
    if "annotation" in lowered or "read_only" in lowered:
        return "align MCP annotations with the handler's observed side effects"
    if "description" in lowered or "poison" in lowered:
        return "remove hidden instructions and keep descriptions factual and capability-scoped"
    return "review the located evidence and add a narrow, verifiable control"


def raw_finding(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    engine: AnalyzerEngine,
    engine_version: str,
    rule_id: str,
    severity: Severity,
    confidence: float,
    line: int,
    excerpt: str,
    root_cause: str,
    impact: str,
    signals: Iterable[str],
    binding: McpObjectBinding | None = None,
    parameter: str | None = None,
    labels: tuple[TaintLabel, ...] = (),
    source_trust: SourceTrust = SourceTrust.UNTRUSTED,
    external_target: str | None = None,
    taint_path: TaintPathContract | None = None,
    completeness: AnalysisCompleteness = AnalysisCompleteness.COMPLETE,
    truncation_reason: str | None = None,
    candidate_only: bool = False,
    mitigations: tuple[str, ...] = (),
    details: dict[str, JsonValue] | None = None,
    affected_asset: str | None = None,
    entry_location: str | None = None,
    reachable: ReachabilityStatus | None = None,
    auto_triggered: bool = False,
) -> RawAnalyzerFinding:
    coefficient = _CONTEXT_COEFFICIENT.get(unit.role.value, 0.70)
    return RawAnalyzerFinding(
        target_type=TargetType.MCP_SOURCE,
        target_hash=plan.target_hash,
        rule_id=rule_id,
        rule_version=RULE_VERSION,
        engine=engine,
        engine_version=engine_version,
        severity=severity,
        raw_confidence=confidence,
        calibrated_confidence=round(confidence * coefficient, 4),
        raw_location=OriginalLocation(
            path=unit.relative_path,
            line=max(1, line),
            object_reference=(
                f"{binding.kind.value}:{binding.name}" if binding is not None else None
            ),
        ),
        raw_excerpt=excerpt,
        raw_payload={
            "signals": list(signals),
            "tool_name": binding.name if binding else None,
            "handler_symbol": binding.handler_symbol if binding else None,
            "parameter": parameter,
            "candidate_only": candidate_only,
            "c_i": confidence,
            "context_coefficient": coefficient,
            "file_role": unit.role.value,
            **(details or {}),
        },
        root_cause=root_cause,
        affected_asset=affected_asset
        or (f"mcp:{binding.kind.value}:{binding.name}" if binding else unit.relative_path),
        external_target=external_target,
        entry_location=entry_location
        or (f"{unit.relative_path}:{binding.source_line}" if binding else unit.relative_path),
        labels=labels,
        source_trust=source_trust,
        taint_path=taint_path,
        reachable=reachable
        if reachable is not None
        else ReachabilityStatus.REACHABLE
        if binding
        else ReachabilityStatus.UNKNOWN,
        auto_triggered=auto_triggered,
        mitigations=mitigations or (_remediation(root_cause),),
        analysis_completeness=completeness,
        truncation_reason=truncation_reason,
        impact=impact,
        evidence_tier=EvidenceTier.CANDIDATE if candidate_only else EvidenceTier.FORMAL,
    )
