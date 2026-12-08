from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agentshield.agentguard.contracts.v1 import (
    ReachabilityStatus,
    Severity,
    SourceTrust,
    TaintLabel,
)
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence import EvidenceService
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterResult,
    Finding,
    OriginalLocation,
    RawAnalyzerFinding,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate import BaselineEntry

TARGET_HASH = "4" * 64


def make_skill_raw(
    *,
    engine: AnalyzerEngine = AnalyzerEngine.TAINT,
    rule_id: str = "S-TAINT-GENERIC-001",
    root_cause: str = "untrusted_execution",
    severity: Severity = Severity.HIGH,
    confidence: float = 0.9,
    labels: tuple[TaintLabel, ...] = (TaintLabel.USER_CONTROLLED,),
    sink_type: str = "COMMAND_EXEC",
    state: TaintState = TaintState.TAINTED,
    source_trust: SourceTrust = SourceTrust.UNTRUSTED,
    auto_triggered: bool = False,
    reachable: ReachabilityStatus = ReachabilityStatus.REACHABLE,
    entry_location: str | None = "entry:main",
    line: int = 10,
    source_location: str = "src/action.py:5",
    sink_location: str = "src/action.py:10",
    affected_asset: str = "skill:generic-helper",
    external_target: str | None = None,
    impact: str = "untrusted data reaches a privileged operation",
    treatment: TaintStepKind | None = None,
    treatment_sink: str | None = None,
    treatment_state: TaintState = TaintState.VALIDATED,
    treatment_proof: ProofStatus = ProofStatus.PROVEN,
    treatment_preconditions: tuple[str, ...] = ("fixed allowlist dominates sink",),
    context_coefficient: float = 0.8,
    file_role: str | None = None,
    include_context_coefficient: bool = True,
    include_taint_path: bool = True,
) -> RawAnalyzerFinding:
    steps: list[TaintStep] = [
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location="src/action.py:8",
            input_labels=labels,
            output_labels=labels,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=confidence,
            rule_id="S-FLOW-001",
            evidence_refs=("flow:evidence",),
        )
    ]
    final_state = state
    if treatment is not None:
        output_state = (
            TaintState.UNKNOWN
            if treatment_proof is ProofStatus.UNPROVEN
            else TaintState.TAINTED
            if treatment_proof is ProofStatus.BYPASSED
            else treatment_state
        )
        final_state = output_state
        steps.append(
            TaintStep(
                kind=treatment,
                location="src/action.py:9",
                input_labels=labels,
                output_labels=labels,
                input_state=TaintState.TAINTED,
                output_state=output_state,
                confidence=confidence,
                rule_id="S-TREAT-001",
                evidence_refs=("treatment:evidence",),
                applicable_sinks=(treatment_sink or sink_type,),
                preconditions=treatment_preconditions,
                proof_status=treatment_proof,
            )
        )
    path = TaintPathContract(
        path_id=f"path-{rule_id}-{line}",
        target_hash=TARGET_HASH,
        source=TaintEndpoint(
            endpoint_type="external_input",
            location=source_location,
            labels=labels,
            confidence=confidence,
            rule_id="S-SOURCE-001",
            evidence_refs=("source:evidence",),
        ),
        source_trust=source_trust,
        steps=tuple(steps),
        sink=TaintEndpoint(
            endpoint_type=sink_type,
            location=sink_location,
            labels=labels,
            confidence=confidence,
            rule_id="S-SINK-001",
            evidence_refs=("sink:evidence",),
        ),
        impact=impact,
        state=final_state,
        confidence=confidence,
        analysis_complete=True,
    )
    return RawAnalyzerFinding(
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        rule_id=rule_id,
        rule_version="skill-rules-1.1.0",
        engine=engine,
        engine_version=f"{engine.value}-1.1.0",
        severity=severity,
        raw_confidence=confidence,
        calibrated_confidence=confidence,
        raw_location=OriginalLocation(path="src/action.py", line=line),
        raw_excerpt="generic evidence",
        raw_payload={
            "c_i": confidence,
            **(
                {"context_coefficient": (1.0 if auto_triggered else context_coefficient)}
                if include_context_coefficient
                else {}
            ),
            **({"file_role": file_role} if file_role else {}),
        },
        root_cause=root_cause,
        affected_asset=affected_asset,
        external_target=external_target,
        entry_location=entry_location,
        labels=labels,
        source_trust=source_trust,
        taint_path=path if include_taint_path else None,
        reachable=reachable,
        auto_triggered=auto_triggered,
        required_privilege=("system_control",) if sink_type == "COMMAND_EXEC" else (),
        mitigations=(),
        analysis_completeness=AnalysisCompleteness.COMPLETE,
        impact=impact,
    )


def cluster_result(*raw_findings: RawAnalyzerFinding) -> ClusterResult:
    service = EvidenceService()
    findings = service.normalize(raw_findings)
    return service.cluster(findings)


def exact_baseline(
    finding: Finding,
    *,
    now: datetime | None = None,
    baseline_id: str = "baseline-1",
) -> BaselineEntry:
    timestamp = now or datetime(2026, 1, 1, tzinfo=UTC)
    high = finding.severity in {Severity.HIGH, Severity.CRITICAL}
    return BaselineEntry(
        baseline_id=baseline_id,
        target_hash=finding.target_hash,
        rule_id=finding.rule_id,
        rule_version=finding.rule_version,
        finding_fingerprint=finding.finding_id,
        location_fingerprint=(finding.location.canonical() if finding.location else "0" * 64),
        severity=finding.severity,
        approved_at=timestamp - timedelta(days=1),
        expires_at=timestamp + timedelta(days=30),
        approver="security@example.test" if high else None,
        code_hash=finding.target_hash if high else None,
        reason="reviewed business requirement" if high else None,
        compensating_controls=("isolated execution",) if high else (),
    )
