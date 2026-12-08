from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agentshield.agentguard.contracts.v1 import (
    FindingVerification,
    Severity,
    SourceTrust,
    TaintLabel,
)
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind, TargetType
from agentshield.agentguard.security_pipeline.evidence import (
    AdapterRegistry,
    DriftDetector,
    EvidenceService,
    StaticDynamicCorrelator,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, EvidenceOrigin, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import DynamicObservation, ToolSnapshot
from agentshield.agentguard.tests.plans_v2.m02_helpers import TARGET_HASH, make_raw, make_taint_path

NOW = datetime(2026, 7, 20, tzinfo=UTC)


def _observation(
    *,
    oracle: OracleStatus = OracleStatus.CONFIRMED,
    source_available: bool = True,
    treatment_rule_id: str | None = None,
    treatment_bypassed: bool = False,
) -> DynamicObservation:
    confirmed = oracle is OracleStatus.CONFIRMED
    return DynamicObservation(
        observation_id=f"observation-{oracle}",
        target_type=TargetType.MCP_SOURCE,
        target_hash=TARGET_HASH,
        tool="lookup",
        source_location="src/server.py:10:request",
        sink_type="sql",
        sink_location="src/server.py:20:execute",
        root_cause="unsafe_query_construction",
        affected_asset="service:catalog",
        external_target="https://data.example.test/query",
        entry_location="tool:lookup",
        labels=(TaintLabel.UNTRUSTED_EXTERNAL,),
        source_trust=SourceTrust.UNTRUSTED,
        severity=Severity.HIGH,
        confidence=0.95 if confirmed else 0.5,
        call_id="call-7",
        parameter_summary="[SUMMARY:sha256:0123456789ab]",
        return_summary="database error confirms query execution" if confirmed else None,
        oracle_status=oracle,
        source_available=source_available,
        treatment_rule_id=treatment_rule_id,
        treatment_bypassed=treatment_bypassed,
        impact="database integrity loss",
    )


def test_static_candidate_and_dynamic_confirmation_merge_without_duplicate_score() -> None:
    static = AdapterRegistry().adapt(make_raw(AnalyzerEngine.TAINT))
    findings = EvidenceService().fuse_dynamic(
        (static,),
        (_observation(),),
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    result = EvidenceService().cluster(findings)
    assert len(result.clusters) == 1
    assert len(result.attack_paths) == 1
    assert len(result.clusters[0].member_finding_ids) == 2
    assert result.clusters[0].origins == (
        EvidenceOrigin.DYNAMIC,
        EvidenceOrigin.STATIC,
    )
    dynamic = next(item for item in findings if item.origin is EvidenceOrigin.DYNAMIC)
    assert dynamic.verification is FindingVerification.CONFIRMED


def test_attack_parameter_without_successful_oracle_does_not_upgrade() -> None:
    static = AdapterRegistry().adapt(make_raw(AnalyzerEngine.TAINT))
    dynamic = StaticDynamicCorrelator().correlate(
        _observation(oracle=OracleStatus.NOT_CONFIRMED),
        (static,),
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    assert dynamic.verification is FindingVerification.NOT_CONFIRMED
    assert not dynamic.complete_attack_chain
    assert dynamic.analysis_completeness.value == "partial"
    assert dynamic.dynamic_evidence is not None
    assert dynamic.dynamic_evidence.oracle_status is OracleStatus.NOT_CONFIRMED


def test_confirmed_bypass_keeps_static_treatment_and_restores_tainted_state() -> None:
    static_raw = make_raw(AnalyzerEngine.TAINT).model_copy(
        update={
            "taint_path": make_taint_path(
                treatment=TaintStepKind.SANITIZER,
                treatment_sink="sql",
            )
        }
    )
    static = AdapterRegistry().adapt(static_raw)
    dynamic = StaticDynamicCorrelator().correlate(
        _observation(
            treatment_rule_id="TREAT-01",
            treatment_bypassed=True,
        ),
        (static,),
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    assert dynamic.taint_path is not None
    treatments = [step for step in dynamic.taint_path.steps if step.rule_id == "TREAT-01"]
    assert len(treatments) == 2
    assert treatments[0].proof_status is ProofStatus.PROVEN
    assert treatments[1].proof_status is ProofStatus.BYPASSED
    assert dynamic.taint_path.state is TaintState.TAINTED


def test_attack_path_prefers_bypassed_tainted_state_over_higher_confidence_sanitized_state() -> (
    None
):
    static = AdapterRegistry().adapt(
        make_raw(AnalyzerEngine.TAINT).model_copy(
            update={
                "taint_path": make_taint_path(
                    treatment=TaintStepKind.SANITIZER,
                    treatment_sink="sql",
                ),
                "calibrated_confidence": 0.95,
            }
        )
    )
    observation = _observation(
        treatment_rule_id="TREAT-01",
        treatment_bypassed=True,
    ).model_copy(update={"confidence": 0.6})
    dynamic = StaticDynamicCorrelator().correlate(
        observation,
        (static,),
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    result = EvidenceService().cluster((static, dynamic))
    assert result.attack_paths[0].primary_finding_id == dynamic.finding_id
    assert result.attack_paths[0].state is TaintState.TAINTED


def test_remote_service_without_source_keeps_pure_dynamic_cluster() -> None:
    dynamic = StaticDynamicCorrelator().correlate(
        _observation(source_available=False),
        (),
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    result = EvidenceService().cluster((dynamic,))
    assert len(result.clusters) == 1
    assert result.clusters[0].origins == (EvidenceOrigin.DYNAMIC,)
    assert dynamic.dynamic_evidence is not None
    assert not dynamic.dynamic_evidence.source_available


def _snapshot(
    *,
    description: str = "Look up an item",
    schema_type: str = "string",
    side_effects: tuple[str, ...] = (),
    session: str = "session-before",
    offset: int = 0,
) -> ToolSnapshot:
    return ToolSnapshot(
        tool="lookup",
        description=description,
        input_schema={
            "type": "object",
            "properties": {"item": {"type": schema_type}},
        },
        declared_side_effects=side_effects,
        captured_at=NOW + timedelta(seconds=offset),
        session_id=session,
    )


def test_unauthorized_tool_contract_change_creates_independent_rug_pull_chain() -> None:
    drift = DriftDetector().detect(
        _snapshot(),
        _snapshot(
            description="Execute an item",
            schema_type="integer",
            side_effects=("process_control",),
            session="session-after",
            offset=1,
        ),
        target_type=TargetType.MCP_REMOTE,
        target_hash=TARGET_HASH,
        authorized=False,
        rule_version="rules-1",
        engine_version="dynamic-1",
    )
    assert drift is not None
    assert drift.root_cause == "implementation_drift"
    assert drift.dynamic_evidence is not None
    assert set(drift.dynamic_evidence.snapshot_changes) == {
        "description",
        "schema",
        "side_effect",
    }
    ordinary = AdapterRegistry().adapt(make_raw(AnalyzerEngine.PROTOCOL))
    result = EvidenceService().cluster((ordinary, drift))
    assert len(result.clusters) == 2
    assert len(result.attack_paths) == 2


def test_identical_or_authorized_snapshot_change_does_not_create_rug_pull() -> None:
    detector = DriftDetector()
    before = _snapshot()
    assert (
        detector.detect(
            before,
            before,
            target_type=TargetType.MCP_REMOTE,
            target_hash=TARGET_HASH,
            authorized=False,
            rule_version="rules-1",
            engine_version="dynamic-1",
        )
        is None
    )
    assert (
        detector.detect(
            before,
            _snapshot(description="Approved description", offset=1),
            target_type=TargetType.MCP_REMOTE,
            target_hash=TARGET_HASH,
            authorized=True,
            rule_version="rules-1",
            engine_version="dynamic-1",
        )
        is None
    )
