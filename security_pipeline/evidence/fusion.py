"""Static/dynamic correlation, Oracle gating, bypass history, and drift chains."""

from __future__ import annotations

import re
from collections.abc import Iterable

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence.adapters import AdapterRegistry
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    DriftKind,
    OracleStatus,
)
from agentshield.agentguard.security_pipeline.evidence.models import (
    DriftEvidence,
    DynamicEvidence,
    DynamicObservation,
    Finding,
    OriginalLocation,
    RawAnalyzerFinding,
    ToolSnapshot,
)


def _matching_static(
    observation: DynamicObservation, findings: Iterable[Finding]
) -> Finding | None:
    matches = [
        finding
        for finding in findings
        if finding.origin.value == "static"
        and finding.target_hash == observation.target_hash
        and finding.root_cause.casefold() == observation.root_cause.casefold()
        and finding.affected_asset == observation.affected_asset
        and finding.taint_path is not None
        and finding.taint_path.source.location == observation.source_location
        and finding.taint_path.sink.location == observation.sink_location
        and finding.taint_path.sink.endpoint_type == observation.sink_type
        and (
            finding.location is None
            or finding.location.tool is None
            or finding.location.tool == observation.tool
        )
    ]
    return max(
        matches,
        key=lambda item: (item.complete_attack_chain, item.calibrated_confidence),
        default=None,
    )


def _dynamic_evidence(observation: DynamicObservation) -> DynamicEvidence:
    def summary(value: str) -> str:
        if value == "[no invocation parameters]" or re.fullmatch(
            r"\[SUMMARY:sha256:[a-f0-9]{12,64}\]", value
        ):
            return value
        return f"[SUMMARY:sha256:{canonical_sha256(value)[:12]}]"

    return DynamicEvidence(
        call_id=observation.call_id,
        tool=observation.tool,
        parameter_summary=summary(observation.parameter_summary),
        return_summary=(
            summary(observation.return_summary) if observation.return_summary is not None else None
        ),
        process_diff=tuple(summary(item) for item in observation.process_diff),
        file_diff=tuple(summary(item) for item in observation.file_diff),
        network_diff=tuple(summary(item) for item in observation.network_diff),
        canary_evidence=observation.canary_evidence,
        oracle_status=observation.oracle_status,
        source_available=observation.source_available,
    )


def _pure_dynamic_path(observation: DynamicObservation) -> TaintPathContract:
    evidence_ref = f"dynamic:{observation.observation_id}"
    steps: tuple[TaintStep, ...] = (
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location=f"tool:{observation.tool}:dynamic_oracle",
            input_labels=observation.labels,
            output_labels=observation.labels,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=observation.confidence,
            rule_id="DYN-ORACLE-CONFIRMED",
            evidence_refs=(evidence_ref,),
            proof_status=ProofStatus.PROVEN,
        ),
    )
    state = TaintState.TAINTED
    if observation.oracle_status is not OracleStatus.CONFIRMED:
        steps = (
            TaintStep(
                kind=TaintStepKind.PROPAGATION,
                location=f"tool:{observation.tool}:oracle",
                input_labels=observation.labels,
                output_labels=observation.labels,
                input_state=TaintState.TAINTED,
                output_state=TaintState.UNKNOWN,
                confidence=observation.confidence,
                rule_id="DYN-ORACLE-INCOMPLETE",
                evidence_refs=(evidence_ref,),
            ),
        )
        state = TaintState.UNKNOWN
    complete = observation.oracle_status is OracleStatus.CONFIRMED
    return TaintPathContract(
        path_id=stable_id("taint_path", observation.target_hash, observation.observation_id),
        target_hash=observation.target_hash,
        source=TaintEndpoint(
            endpoint_type="dynamic_parameter",
            location=observation.source_location,
            labels=observation.labels,
            confidence=observation.confidence,
            rule_id="DYN-SOURCE",
            evidence_refs=(evidence_ref,),
        ),
        source_trust=observation.source_trust,
        steps=steps,
        sink=TaintEndpoint(
            endpoint_type=observation.sink_type,
            location=observation.sink_location,
            labels=observation.labels,
            confidence=observation.confidence,
            rule_id="DYN-SINK",
            evidence_refs=(evidence_ref,),
        ),
        impact=observation.impact,
        state=state,
        confidence=observation.confidence,
        analysis_complete=complete,
        truncation_reason=None if complete else "oracle_not_confirmed",
    )


def _path_with_bypass(
    static_path: TaintPathContract, observation: DynamicObservation
) -> TaintPathContract:
    treatment = next(
        (
            step
            for step in reversed(static_path.steps)
            if step.rule_id == observation.treatment_rule_id
            and step.kind
            in {
                TaintStepKind.GUARD,
                TaintStepKind.VALIDATOR,
                TaintStepKind.SANITIZER,
                TaintStepKind.DECLASSIFIER,
            }
        ),
        None,
    )
    if treatment is None:
        raise ValueError("bypassed treatment rule is not present in the static path")
    bypass = TaintStep(
        kind=treatment.kind,
        location=treatment.location,
        input_labels=static_path.sink.labels,
        output_labels=static_path.sink.labels,
        input_state=static_path.state,
        output_state=TaintState.TAINTED,
        confidence=observation.confidence,
        rule_id=treatment.rule_id,
        evidence_refs=(
            *treatment.evidence_refs,
            f"dynamic:{observation.observation_id}",
        ),
        applicable_sinks=treatment.applicable_sinks,
        preconditions=treatment.preconditions,
        proof_status=ProofStatus.BYPASSED,
    )
    return TaintPathContract(
        **{
            **static_path.model_dump(),
            "steps": (*static_path.steps, bypass),
            "state": TaintState.TAINTED,
            "confidence": max(static_path.confidence, observation.confidence),
            "analysis_complete": True,
            "truncation_reason": None,
        }
    )


def _path_with_dynamic_confirmation(
    static_path: TaintPathContract,
    observation: DynamicObservation,
) -> TaintPathContract:
    """Close a statically reconstructed path with independent runtime proof."""

    confirmation = TaintStep(
        kind=TaintStepKind.PROPAGATION,
        location=f"tool:{observation.tool}:dynamic_oracle",
        input_labels=static_path.sink.labels,
        output_labels=static_path.sink.labels,
        input_state=static_path.state,
        output_state=TaintState.TAINTED,
        confidence=observation.confidence,
        rule_id="DYN-ORACLE-CONFIRMED",
        evidence_refs=(f"dynamic:{observation.observation_id}",),
        proof_status=ProofStatus.PROVEN,
    )
    return TaintPathContract(
        **{
            **static_path.model_dump(),
            "steps": (*static_path.steps, confirmation),
            "state": TaintState.TAINTED,
            "confidence": max(static_path.confidence, observation.confidence),
            "analysis_complete": True,
            "truncation_reason": None,
        }
    )


class StaticDynamicCorrelator:
    def __init__(self, adapters: AdapterRegistry | None = None) -> None:
        self.adapters = adapters or AdapterRegistry()

    def correlate(
        self,
        observation: DynamicObservation,
        static_findings: Iterable[Finding],
        *,
        rule_version: str,
        engine_version: str,
    ) -> Finding:
        candidate = _matching_static(observation, static_findings)
        path = (
            candidate.taint_path
            if candidate is not None and candidate.taint_path is not None
            else _pure_dynamic_path(observation)
        )
        if observation.treatment_bypassed:
            if candidate is None or candidate.taint_path is None:
                raise ValueError("treatment bypass requires a matching static treatment path")
            path = _path_with_bypass(candidate.taint_path, observation)
        elif (
            candidate is not None
            and candidate.taint_path is not None
            and observation.oracle_status is OracleStatus.CONFIRMED
        ):
            path = _path_with_dynamic_confirmation(candidate.taint_path, observation)
        complete = observation.oracle_status is OracleStatus.CONFIRMED and path.analysis_complete
        raw = RawAnalyzerFinding(
            target_type=observation.target_type,
            target_hash=observation.target_hash,
            rule_id=f"DYN-{observation.root_cause.upper().replace(' ', '-')}",
            rule_version=rule_version,
            engine=AnalyzerEngine.DYNAMIC,
            engine_version=engine_version,
            severity=observation.severity,
            raw_confidence=observation.confidence,
            calibrated_confidence=observation.confidence,
            raw_location=OriginalLocation(object_reference=f"tool:{observation.tool}"),
            raw_excerpt=f"dynamic observation {observation.observation_id}",
            raw_payload={
                "parameters": observation.parameter_summary,
                "return": observation.return_summary,
                "call_id": observation.call_id,
                "oracle": observation.oracle_status,
            },
            root_cause=observation.root_cause,
            affected_asset=observation.affected_asset,
            external_target=observation.external_target,
            entry_location=observation.entry_location,
            labels=observation.labels,
            source_trust=observation.source_trust,
            taint_path=path,
            reachable=ReachabilityStatus.REACHABLE,
            auto_triggered=False,
            analysis_completeness=(
                AnalysisCompleteness.COMPLETE if complete else AnalysisCompleteness.PARTIAL
            ),
            truncation_reason=None if complete else "oracle_not_confirmed",
            dynamic_evidence=_dynamic_evidence(observation),
            impact=observation.impact,
        )
        return self.adapters.adapt(raw)


class DriftDetector:
    def __init__(self, adapters: AdapterRegistry | None = None) -> None:
        self.adapters = adapters or AdapterRegistry()

    def detect(
        self,
        before: ToolSnapshot,
        after: ToolSnapshot,
        *,
        target_type: TargetType,
        target_hash: str,
        authorized: bool,
        rule_version: str,
        engine_version: str,
    ) -> Finding | None:
        drift: list[DriftKind] = []
        if before.description != after.description:
            drift.append(DriftKind.DESCRIPTION)
        if before.input_schema != after.input_schema:
            drift.append(DriftKind.SCHEMA)
        if before.declared_side_effects != after.declared_side_effects:
            drift.append(DriftKind.SIDE_EFFECT)
        if not drift or authorized:
            return None
        drift_evidence = DriftEvidence(
            drift_kinds=tuple(drift),
            before_fingerprint=before.fingerprint,
            after_fingerprint=after.fingerprint,
            authorized=False,
            trigger_session=after.session_id,
        )
        dynamic = DynamicEvidence(
            call_id=f"snapshot:{after.session_id}",
            tool=after.tool,
            parameter_summary="[no invocation parameters]",
            return_summary=(
                f"[SUMMARY:sha256:"
                f"{canonical_sha256('unauthorized Tool snapshot change observed')[:12]}]"
            ),
            snapshot_changes=tuple(item.value for item in drift),
            oracle_status=OracleStatus.CONFIRMED,
            source_available=False,
        )
        raw = RawAnalyzerFinding(
            target_type=target_type,
            target_hash=target_hash,
            rule_id="MCP-RUG-PULL",
            rule_version=rule_version,
            engine=AnalyzerEngine.DYNAMIC,
            engine_version=engine_version,
            severity=Severity.HIGH,
            raw_confidence=1.0,
            calibrated_confidence=1.0,
            raw_location=OriginalLocation(object_reference=f"tool:{after.tool}"),
            raw_excerpt="unauthorized Tool contract drift",
            raw_payload=drift_evidence.model_dump(mode="json"),
            root_cause="implementation_drift",
            affected_asset=f"tool:{after.tool}",
            labels=(),
            analysis_completeness=AnalysisCompleteness.COMPLETE,
            dynamic_evidence=dynamic,
            impact="remote implementation differs from the approved Tool contract",
        )
        return self.adapters.adapt(raw)
