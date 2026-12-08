"""Shared, side-effect-free helpers for M03 analyzers."""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import OriginalLocation, RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection.models import ReachabilityKind, ScanUnit, SkillScanPlan

RULE_VERSION = "skill-rules-1.1.0"

_REACHABILITY = {
    ReachabilityKind.AUTO_TRIGGERED: ReachabilityStatus.REACHABLE,
    ReachabilityKind.USER_INVOKED: ReachabilityStatus.REACHABLE,
    ReachabilityKind.SUPPORTING: ReachabilityStatus.UNKNOWN,
    ReachabilityKind.NON_EXECUTABLE: ReachabilityStatus.UNREACHABLE,
    ReachabilityKind.UNREACHABLE: ReachabilityStatus.UNREACHABLE,
    ReachabilityKind.UNKNOWN: ReachabilityStatus.UNKNOWN,
}
_PYTHON_FENCE = re.compile(
    r"^ {0,3}```[ \t]*(?:python|py)[^\r\n]*\r?\n"
    r"(?P<source>.*?)"
    r"(?:^ {0,3}```[ \t]*$(?:\r?\n)?|\Z)",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)


def read_unit(root: Path, unit: ScanUnit) -> str | None:
    """Read text only; never import, source, spawn, or execute a target file."""

    path = root / unit.relative_path
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None


def python_sources(root: Path, unit: ScanUnit) -> tuple[tuple[str, int], ...]:
    """Return Python source and its zero-based line offset within the original file."""

    text = read_unit(root, unit)
    if text is None:
        return ()
    if unit.language == "python":
        return ((text, 0),)
    if unit.language != "markdown":
        return ()
    return tuple(
        (match.group("source"), text.count("\n", 0, match.start("source")))
        for match in _PYTHON_FENCE.finditer(text)
    )


def line_excerpt(text: str, line: int, *, radius: int = 1) -> str:
    lines = text.splitlines()
    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])


def raw_finding(
    *,
    plan: SkillScanPlan,
    unit: ScanUnit,
    engine: AnalyzerEngine,
    engine_version: str,
    rule_id: str,
    severity: Severity,
    confidence: float,
    line: int,
    excerpt: str,
    root_cause: str,
    impact: str,
    category: str,
    signals: Iterable[str],
    labels: tuple[TaintLabel, ...] = (),
    external_target: str | None = None,
    mitigations: tuple[str, ...] = (),
    completeness: AnalysisCompleteness = AnalysisCompleteness.COMPLETE,
    truncation_reason: str | None = None,
    taint_path: TaintPathContract | None = None,
    payload_extra: dict[str, JsonValue] | None = None,
    reachable_override: ReachabilityStatus | None = None,
) -> RawAnalyzerFinding:
    calibrated = round(confidence * unit.context_coefficient, 4)
    return RawAnalyzerFinding(
        target_type=TargetType.SKILL,
        target_hash=plan.target_hash,
        rule_id=rule_id,
        rule_version=RULE_VERSION,
        engine=engine,
        engine_version=engine_version,
        severity=severity,
        raw_confidence=confidence,
        calibrated_confidence=calibrated,
        raw_location=OriginalLocation(path=unit.relative_path, line=line),
        raw_excerpt=excerpt,
        raw_payload={
            "category": category,
            "signals": list(signals),
            "c_i": confidence,
            "context_coefficient": unit.context_coefficient,
            "file_role": unit.role.value,
            **(payload_extra or {}),
        },
        root_cause=root_cause,
        affected_asset=unit.relative_path,
        external_target=external_target,
        entry_location=unit.relative_path if unit.auto_triggered else None,
        labels=labels,
        source_trust=SourceTrust.UNTRUSTED,
        taint_path=taint_path,
        reachable=reachable_override or _REACHABILITY[unit.reachability],
        auto_triggered=unit.auto_triggered,
        mitigations=mitigations,
        analysis_completeness=completeness,
        truncation_reason=truncation_reason,
        impact=impact,
    )
