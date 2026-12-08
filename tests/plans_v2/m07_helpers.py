from __future__ import annotations

from agentshield.agentguard.contracts.v1 import (
    ReachabilityStatus,
    Severity,
    SourceTrust,
    TaintLabel,
)
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence import EvidenceService
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    OracleStatus,
)
from agentshield.agentguard.security_pipeline.evidence.models import (
    ClusterResult,
    DynamicEvidence,
    OriginalLocation,
    RawAnalyzerFinding,
)

TARGET_HASH = "7" * 64


def make_mcp_raw(
    *,
    engine: AnalyzerEngine = AnalyzerEngine.TAINT,
    rule_id: str = "MCP-TAINT-001",
    root_cause: str = "tool_parameter_to_command_exec",
    tool: str = "operate",
    sink_type: str = "COMMAND_EXEC",
    labels: tuple[TaintLabel, ...] = (TaintLabel.USER_CONTROLLED,),
    state: TaintState = TaintState.TAINTED,
    confidence: float = 0.9,
    target_type: TargetType = TargetType.MCP_REMOTE,
    dynamic_oracle: OracleStatus | None = None,
    side_effect: str | None = None,
    external_target: str | None = None,
    source_location: str | None = None,
    sink_location: str | None = None,
    affected_asset: str | None = None,
    treatment_preconditions: tuple[str, ...] = (),
    treatment_proof: ProofStatus = ProofStatus.PROVEN,
    auto_triggered: bool = False,
) -> RawAnalyzerFinding:
    source = source_location or f"tool:{tool}:parameter"
    sink = sink_location or f"tool:{tool}:{sink_type}"
    asset = affected_asset or f"tool:{tool}"
    steps: list[TaintStep] = [
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location=f"tool:{tool}:handler",
            input_labels=labels,
            output_labels=labels,
            input_state=TaintState.TAINTED,
            output_state=state,
            confidence=confidence,
            rule_id="MCP-FLOW-001",
            evidence_refs=("flow:evidence",),
        )
    ]
    final_state = state
    if treatment_preconditions:
        final_state = (
            TaintState.TAINTED if treatment_proof is ProofStatus.BYPASSED else TaintState.VALIDATED
        )
        steps.append(
            TaintStep(
                kind=TaintStepKind.GUARD,
                location=f"tool:{tool}:guard",
                input_labels=labels,
                output_labels=labels,
                input_state=TaintState.TAINTED,
                output_state=final_state,
                confidence=confidence,
                rule_id="MCP-GUARD-001",
                evidence_refs=("guard:evidence",),
                applicable_sinks=(sink_type,),
                preconditions=treatment_preconditions,
                proof_status=treatment_proof,
            )
        )
    path = TaintPathContract(
        path_id=f"path-{rule_id}-{tool}-{sink_type}",
        target_hash=TARGET_HASH,
        source=TaintEndpoint(
            endpoint_type="tool_parameter",
            location=source,
            labels=labels,
            confidence=confidence,
            rule_id="MCP-SOURCE-001",
            evidence_refs=("source:evidence",),
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=tuple(steps),
        sink=TaintEndpoint(
            endpoint_type=sink_type,
            location=sink,
            labels=labels,
            confidence=confidence,
            rule_id="MCP-SINK-001",
            evidence_refs=("sink:evidence",),
        ),
        impact=f"{root_cause} affects {asset}",
        state=final_state,
        confidence=confidence,
        analysis_complete=True,
    )
    dynamic = None
    if dynamic_oracle is not None:
        confirmed = dynamic_oracle is OracleStatus.CONFIRMED
        dynamic = DynamicEvidence(
            call_id=f"call-{rule_id}",
            tool=tool,
            parameter_summary="[SUMMARY:sha256:0123456789ab]",
            return_summary=("[SUMMARY:sha256:abcdef012345]" if confirmed else None),
            process_diff=(("[SUMMARY:sha256:111111111111]",) if side_effect == "process" else ()),
            file_diff=(("[SUMMARY:sha256:222222222222]",) if side_effect == "file" else ()),
            network_diff=(("[SUMMARY:sha256:333333333333]",) if side_effect == "network" else ()),
            canary_evidence=("canary-observed",) if confirmed else (),
            snapshot_changes=("schema",) if root_cause == "implementation_drift" else (),
            oracle_status=dynamic_oracle,
            source_available=engine is not AnalyzerEngine.DYNAMIC,
        )
    return RawAnalyzerFinding(
        target_type=target_type,
        target_hash=TARGET_HASH,
        rule_id=rule_id,
        rule_version="mcp-rules-1.1.0",
        engine=engine,
        engine_version=f"{engine.value}-1.1.0",
        severity=Severity.HIGH,
        raw_confidence=confidence,
        calibrated_confidence=confidence,
        raw_location=OriginalLocation(object_reference=f"tool:{tool}"),
        raw_excerpt="generic MCP evidence",
        raw_payload={"tool_name": tool},
        root_cause=root_cause,
        affected_asset=asset,
        external_target=external_target,
        entry_location=f"tool:{tool}",
        labels=labels,
        source_trust=SourceTrust.UNTRUSTED,
        taint_path=path,
        reachable=ReachabilityStatus.REACHABLE,
        auto_triggered=auto_triggered,
        required_privilege=(
            ("high_impact",) if sink_type in {"COMMAND_EXEC", "HIGH_IMPACT_TOOL"} else ()
        ),
        analysis_completeness=AnalysisCompleteness.COMPLETE,
        dynamic_evidence=dynamic,
        impact=f"{root_cause} affects {asset}",
    )


def mcp_cluster_result(*raw_findings: RawAnalyzerFinding) -> ClusterResult:
    service = EvidenceService()
    findings = service.normalize(raw_findings)
    return service.cluster(findings)
