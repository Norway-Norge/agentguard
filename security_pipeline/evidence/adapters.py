"""Analyzer adapters that normalize every engine into the same Finding contract."""

from __future__ import annotations

import html
import re
from pathlib import Path
from typing import Any, cast

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.core.redaction import redact_for_logging
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    EvidenceOrigin,
    EvidenceTier,
    NormalizationKind,
    OracleStatus,
)
from agentshield.agentguard.security_pipeline.evidence.models import (
    EvidenceRecord,
    Finding,
    FindingContextAssessment,
    FindingLocation,
    NormalizationTransform,
    OriginalLocation,
    RawAnalyzerFinding,
    finding_id_for,
)
from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.models import InputRejectionReason
from agentshield.agentguard.security_pipeline.input_context.safety import normalize_relative_path

_DYNAMIC_SUMMARY_KEYS = re.compile(
    r"(?:^|_)(?:argument|arguments|parameter|parameters|request|response|return|result)(?:$|_)",
    re.IGNORECASE,
)


def _normalize_symbol(value: str | None) -> str | None:
    if value is None:
        return None
    normalized = re.sub(r"\s+", "", value).replace(".", "::")
    return normalized or None


def normalize_location(
    location: OriginalLocation, *, task_root: Path | None = None
) -> FindingLocation | None:
    """Map raw engine coordinates into stable relative-file/MCP coordinates."""

    relative_path: str | None = None
    if location.path:
        path = Path(location.path)
        if path.is_absolute():
            if task_root is None:
                raise ValueError("absolute analyzer paths require an isolated task root")
            try:
                relative_path = path.resolve().relative_to(task_root.resolve()).as_posix()
            except ValueError as exc:
                raise InputRejected(
                    reason=InputRejectionReason.PATH_TRAVERSAL,
                    message="analyzer location leaves the isolated task root",
                ) from exc
        else:
            relative_path = location.path
        relative_path = normalize_relative_path(relative_path, max_depth=10_000)
    reference = location.object_reference or ""
    coordinates: dict[str, Any] = {
        key: value
        for key, value in {
            "handler": location.handler,
            "config_field": location.config_field,
            "server": location.server,
            "tool": location.tool,
            "resource": location.resource,
            "prompt": location.prompt,
            "session_id": location.session_id,
            "transport": location.transport,
            "call_number": location.call_number,
        }.items()
        if value is not None
    }
    if reference.startswith("tool:"):
        coordinates["tool"] = reference.removeprefix("tool:")
    elif reference.startswith("resource:"):
        coordinates["resource"] = reference.removeprefix("resource:")
    elif reference.startswith("prompt:"):
        coordinates["prompt"] = reference.removeprefix("prompt:")
    elif reference.startswith("server:"):
        coordinates["server"] = reference.removeprefix("server:")
    if not any((relative_path, location.symbol, coordinates)):
        return None
    return FindingLocation(
        relative_path=relative_path,
        line=location.line,
        column=location.column,
        symbol=_normalize_symbol(location.symbol),
        **coordinates,
    )


def _summarize_dynamic_values(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(key): (
                f"[SUMMARY:sha256:{canonical_sha256(item)[:12]}]"
                if _DYNAMIC_SUMMARY_KEYS.search(str(key))
                else _summarize_dynamic_values(item)
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_summarize_dynamic_values(item) for item in value]
    return value


def _normalization_transforms(
    raw_excerpt: str, normalized_excerpt: str, payload: dict[str, JsonValue]
) -> tuple[NormalizationTransform, ...]:
    transforms: list[NormalizationTransform] = []
    if payload.get("encoding"):
        transforms.append(
            NormalizationTransform(
                kind=NormalizationKind.ENCODING,
                description=f"decoded {payload['encoding']} evidence",
            )
        )
    if payload.get("serialized"):
        transforms.append(
            NormalizationTransform(
                kind=NormalizationKind.SERIALIZATION,
                description="normalized serialized evidence representation",
            )
        )
    if raw_excerpt.replace("\r\n", "\n").strip() != raw_excerpt:
        transforms.append(
            NormalizationTransform(
                kind=NormalizationKind.FORMATTING,
                description="normalized line endings and surrounding whitespace",
            )
        )
    if html.unescape(raw_excerpt) != raw_excerpt:
        transforms.append(
            NormalizationTransform(
                kind=NormalizationKind.ESCAPING,
                description="decoded escaped evidence text",
            )
        )
    if normalized_excerpt != raw_excerpt and not transforms:
        transforms.append(
            NormalizationTransform(
                kind=NormalizationKind.FORMATTING,
                description="normalized evidence formatting",
            )
        )
    return tuple(transforms)


def normalize_evidence(
    raw: RawAnalyzerFinding,
    *,
    task_root: Path | None = None,
) -> EvidenceRecord:
    location = normalize_location(raw.raw_location, task_root=task_root)
    evidence_hash = canonical_sha256(
        {
            "location": (location.model_dump(mode="json", exclude_none=True) if location else None),
            "excerpt": raw.raw_excerpt,
            "payload": raw.raw_payload,
        }
    )
    normalized_excerpt = html.unescape(raw.raw_excerpt.replace("\r\n", "\n").strip())
    stored_raw_excerpt = raw.raw_excerpt
    if raw.engine is AnalyzerEngine.DYNAMIC and raw.raw_excerpt:
        stored_raw_excerpt = f"[SUMMARY:sha256:{canonical_sha256(raw.raw_excerpt)[:12]}]"
        normalized_excerpt = stored_raw_excerpt
    redacted = redact_for_logging(raw.raw_payload)
    normalized_payload = (
        _summarize_dynamic_values(redacted) if raw.engine is AnalyzerEngine.DYNAMIC else redacted
    )
    return EvidenceRecord(
        evidence_id=stable_id("evidence", raw.engine, evidence_hash),
        evidence_hash=evidence_hash,
        engine=raw.engine,
        engine_version=raw.engine_version,
        original_location=raw.raw_location,
        normalized_location=location,
        raw_excerpt=stored_raw_excerpt,
        normalized_excerpt=normalized_excerpt,
        raw_payload=cast(dict[str, JsonValue], normalized_payload),
        normalized_payload=cast(dict[str, JsonValue], normalized_payload),
        transforms=_normalization_transforms(raw.raw_excerpt, normalized_excerpt, raw.raw_payload),
    )


class AnalyzerAdapter:
    """Engine-specific guard around a shared evidence/Finding normalizer."""

    def __init__(self, engine: AnalyzerEngine) -> None:
        self.engine = engine

    def adapt(self, raw: RawAnalyzerFinding, *, task_root: Path | None = None) -> Finding:
        if raw.engine is not self.engine:
            raise ValueError(f"{self.engine} adapter cannot process {raw.engine} evidence")
        evidence = (normalize_evidence(raw, task_root=task_root),)
        taint_path = (
            None if self.engine in {AnalyzerEngine.REGEX, AnalyzerEngine.YARA} else raw.taint_path
        )
        complete_chain = bool(
            taint_path
            and taint_path.analysis_complete
            and raw.analysis_completeness is AnalysisCompleteness.COMPLETE
        )
        verification = FindingVerification.POTENTIAL
        if self.engine is AnalyzerEngine.TAINT and complete_chain:
            verification = FindingVerification.CONFIRMED
        elif self.engine is AnalyzerEngine.SEMANTIC and (
            raw.analysis_completeness is AnalysisCompleteness.COMPLETE
        ):
            verification = FindingVerification.CONFIRMED
        elif self.engine is AnalyzerEngine.DYNAMIC and raw.dynamic_evidence:
            verification = (
                FindingVerification.CONFIRMED
                if raw.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
                else FindingVerification.NOT_CONFIRMED
            )
        location = evidence[0].normalized_location
        finding_id = finding_id_for(
            target_hash=raw.target_hash,
            rule_id=raw.rule_id,
            location=location,
            evidence=evidence,
        )
        evidence_tier = (
            EvidenceTier.CANDIDATE
            if raw.raw_payload.get("candidate_only") is True
            else raw.evidence_tier
        )
        raw_context = raw.raw_payload.get("context_assessment")
        context_assessment = (
            FindingContextAssessment.model_validate(raw_context)
            if isinstance(raw_context, dict)
            else None
        )
        return Finding(
            finding_id=finding_id,
            target_type=raw.target_type,
            target_hash=raw.target_hash,
            rule_id=raw.rule_id,
            rule_version=raw.rule_version,
            engine=raw.engine,
            engine_version=raw.engine_version,
            severity=raw.severity,
            raw_confidence=raw.raw_confidence,
            calibrated_confidence=raw.calibrated_confidence,
            verification=verification,
            location=location,
            evidence=evidence,
            root_cause=raw.root_cause,
            affected_asset=raw.affected_asset,
            external_target=raw.external_target,
            entry_location=raw.entry_location,
            labels=raw.labels,
            source_trust=raw.source_trust,
            taint_path=taint_path,
            reachable=raw.reachable,
            auto_triggered=raw.auto_triggered,
            required_privilege=raw.required_privilege,
            mitigations=raw.mitigations,
            analysis_completeness=raw.analysis_completeness,
            truncation_reason=raw.truncation_reason,
            complete_attack_chain=complete_chain,
            dynamic_evidence=raw.dynamic_evidence,
            audit=raw.audit,
            impact=raw.impact,
            origin=(
                EvidenceOrigin.DYNAMIC
                if raw.engine is AnalyzerEngine.DYNAMIC
                else EvidenceOrigin.STATIC
            ),
            evidence_tier=evidence_tier,
            active=evidence_tier is EvidenceTier.FORMAL,
            context_assessment=context_assessment,
        )


class AdapterRegistry:
    def __init__(self) -> None:
        self._adapters = {
            engine: AnalyzerAdapter(engine)
            for engine in (
                AnalyzerEngine.REGEX,
                AnalyzerEngine.AST,
                AnalyzerEngine.TAINT,
                AnalyzerEngine.YARA,
                AnalyzerEngine.DEPENDENCY,
                AnalyzerEngine.PROTOCOL,
                AnalyzerEngine.DYNAMIC,
                AnalyzerEngine.LLM,
                AnalyzerEngine.SEMANTIC,
            )
        }

    def adapt(self, raw: RawAnalyzerFinding, *, task_root: Path | None = None) -> Finding:
        return self._adapters[raw.engine].adapt(raw, task_root=task_root)
