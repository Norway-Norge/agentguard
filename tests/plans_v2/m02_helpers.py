from __future__ import annotations

from agentshield.agentguard.contracts.v1 import (
    ReachabilityStatus,
    Severity,
    SourceTrust,
    TaintLabel,
)
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
)
from agentshield.agentguard.security_pipeline.evidence.models import OriginalLocation, RawAnalyzerFinding

TARGET_HASH = "b" * 64
LABELS = (TaintLabel.UNTRUSTED_EXTERNAL,)


def make_taint_path(
    *,
    source: str = "src/server.py:10:request",
    sink_type: str = "sql",
    sink: str = "src/server.py:20:execute",
    treatment: TaintStepKind | None = None,
    treatment_sink: str | None = None,
    treatment_proof: ProofStatus = ProofStatus.PROVEN,
    final_state: TaintState | None = None,
    analysis_complete: bool = True,
) -> TaintPathContract:
    steps: list[TaintStep] = [
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location="src/server.py:14:query",
            input_labels=LABELS,
            output_labels=LABELS,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=0.9,
            rule_id="FLOW-01",
            evidence_refs=("ev-flow",),
        ),
        TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location="src/server.py:16:format",
            input_labels=LABELS,
            output_labels=LABELS,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=0.9,
            rule_id="TRANSFORM-01",
            evidence_refs=("ev-transform",),
        ),
    ]
    state = TaintState.TAINTED
    if treatment is not None:
        state = (
            final_state
            or {
                TaintStepKind.GUARD: TaintState.VALIDATED,
                TaintStepKind.VALIDATOR: TaintState.VALIDATED,
                TaintStepKind.SANITIZER: TaintState.SANITIZED,
                TaintStepKind.DECLASSIFIER: TaintState.DECLASSIFIED,
            }[treatment]
        )
        if treatment_proof is ProofStatus.UNPROVEN:
            state = TaintState.UNKNOWN
        elif treatment_proof is ProofStatus.BYPASSED:
            state = TaintState.TAINTED
        steps.append(
            TaintStep(
                kind=treatment,
                location="src/server.py:18:treatment",
                input_labels=LABELS,
                output_labels=LABELS,
                input_state=TaintState.TAINTED,
                output_state=state,
                confidence=0.85,
                rule_id="TREAT-01",
                evidence_refs=("ev-treatment",),
                applicable_sinks=(treatment_sink or sink_type,),
                preconditions=("input is a string",),
                proof_status=treatment_proof,
            )
        )
    return TaintPathContract(
        path_id=f"path-{source}-{sink}",
        target_hash=TARGET_HASH,
        source=TaintEndpoint(
            endpoint_type="http_parameter",
            location=source,
            labels=LABELS,
            confidence=0.9,
            rule_id="SOURCE-01",
            evidence_refs=("ev-source",),
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=tuple(steps),
        sink=TaintEndpoint(
            endpoint_type=sink_type,
            location=sink,
            labels=LABELS,
            confidence=0.9,
            rule_id="SINK-01",
            evidence_refs=("ev-sink",),
        ),
        impact="untrusted data reaches a privileged sink",
        state=state,
        confidence=0.9,
        analysis_complete=analysis_complete,
        truncation_reason=None if analysis_complete else "call_depth_limit",
    )


def make_raw(
    engine: AnalyzerEngine,
    *,
    rule_id: str | None = None,
    root_cause: str = "unsafe_query_construction",
    affected_asset: str = "service:catalog",
    external_target: str | None = "https://data.example.test/query",
    entry_location: str | None = "tool:lookup",
    source: str = "src/server.py:10:request",
    sink_type: str = "sql",
    sink: str = "src/server.py:20:execute",
    location_path: str = "src/server.py",
    line: int = 20,
    taint: bool | None = None,
    completeness: AnalysisCompleteness = AnalysisCompleteness.COMPLETE,
    truncation_reason: str | None = None,
) -> RawAnalyzerFinding:
    has_taint = engine is AnalyzerEngine.TAINT if taint is None else taint
    return RawAnalyzerFinding(
        target_type=TargetType.MCP_SOURCE,
        target_hash=TARGET_HASH,
        rule_id=rule_id or f"RULE-{engine.value.upper()}",
        rule_version="rules-1",
        engine=engine,
        engine_version=f"{engine.value}-1",
        severity=Severity.HIGH,
        raw_confidence=0.8,
        calibrated_confidence=0.75,
        raw_location=OriginalLocation(
            path=location_path,
            line=line,
            symbol="Catalog.lookup",
            object_reference="tool:lookup",
        ),
        raw_excerpt="execute(query)\r\n",
        raw_payload={"encoding": "utf-8", "match": "execute(query)"},
        root_cause=root_cause,
        affected_asset=affected_asset,
        external_target=external_target,
        entry_location=entry_location,
        labels=LABELS,
        source_trust=SourceTrust.UNTRUSTED,
        taint_path=(
            make_taint_path(source=source, sink_type=sink_type, sink=sink) if has_taint else None
        ),
        reachable=ReachabilityStatus.REACHABLE,
        auto_triggered=True,
        required_privilege=("database_write",),
        analysis_completeness=completeness,
        truncation_reason=truncation_reason,
        impact="database integrity loss",
    )
