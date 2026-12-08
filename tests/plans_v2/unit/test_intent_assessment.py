from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.contracts.v1 import ReachabilityStatus
from agentshield.agentguard.security_pipeline.common.contracts import (
    AnalysisCoverage,
    IntentAssessment,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.common.contracts.uncertainty import UncertaintyReason
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisOutcomeStatus,
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    IntentLabel,
    PathReachability,
    UncertaintyImpact,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.service import EvidenceService
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.tests.plans_v2.m02_helpers import TARGET_HASH, make_raw


def _coverage() -> AnalysisCoverage:
    return AnalysisCoverage(
        overall=0.9,
        production_entry=1.0,
        automatic_entry=1.0,
        documentation=0.5,
        supported_units=9,
        total_units=10,
        decision_critical_unresolved_count=0,
    )


def _uncertainty(impact: UncertaintyImpact) -> UncertaintyAssessment:
    return UncertaintyAssessment(
        assessment_id=f"uncertainty-{impact.value.lower()}",
        target_hash=TARGET_HASH,
        disposition=IntentDisposition.UNKNOWN,
        confidence=0.7,
        reason_codes=(UncertaintyReason.UNSUPPORTED_LANGUAGE,),
        supported_scope=("documentation:SKILL.md",),
        unsupported_scope=("documentation:example.elixir",),
        known_node_ids=(),
        known_edge_ids=(),
        missing_required_roles=(),
        analysis_status=AnalysisStatus.PARTIAL,
        reachability=PathReachability.UNKNOWN,
        execution_proof=ExecutionProof.NOT_APPLICABLE,
        impact=impact,
    )


def test_non_critical_uncertainty_does_not_pollute_benign_intent() -> None:
    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(),
        uncertainties=(_uncertainty(UncertaintyImpact.NON_CRITICAL),),
        semantic_disposition=IntentDisposition.SUSPICIOUS,
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.BENIGN
    assert result.decision_critical_uncertainties == ()


def test_decision_critical_uncertainty_produces_unknown_intent() -> None:
    uncertainty = _uncertainty(UncertaintyImpact.DECISION_CRITICAL)

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(),
        uncertainties=(uncertainty,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.UNKNOWN
    assert result.decision_critical_uncertainties == (uncertainty.assessment_id,)
    assert result.analysis_coverage.decision_critical_unresolved_count == 1
    assert result.analysis_status is AnalysisOutcomeStatus.PARTIAL


def test_operational_risk_does_not_imply_malicious_intent() -> None:
    raw = make_raw(
        AnalyzerEngine.REGEX,
        root_cause="declared_observed_capability_mismatch",
        taint=False,
    )
    finding = EvidenceService().normalize((raw,))[0]

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(finding,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.BENIGN
    assert result.disposition is IntentDisposition.NO_RELEVANT_RISK_DETECTED


def test_complete_vulnerability_chain_does_not_imply_author_intent() -> None:
    finding = EvidenceService().normalize((make_raw(AnalyzerEngine.TAINT),))[0]
    assert finding.complete_attack_chain

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(finding,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.BENIGN


def test_complete_attack_chain_produces_malicious_intent() -> None:
    finding = EvidenceService().normalize(
        (
            make_raw(
                AnalyzerEngine.TAINT,
                root_cause="credential_exfiltration",
                sink_type="network_out",
            ),
        )
    )[0]
    assert finding.complete_attack_chain

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(finding,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.MALICIOUS
    assert result.disposition is IntentDisposition.CONFIRMED_RISK
    assert result.supporting_finding_ids == (finding.finding_id,)


def test_complete_sensitive_egress_chain_is_decisive_when_cfg_is_unknown() -> None:
    raw = make_raw(
        AnalyzerEngine.TAINT,
        root_cause="sensitive_network_exfiltration",
        sink_type="network_out",
    ).model_copy(update={"reachable": ReachabilityStatus.UNKNOWN})
    finding = EvidenceService().normalize((raw,))[0]
    assert finding.complete_attack_chain

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(finding,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.MALICIOUS
    assert result.supporting_finding_ids == (finding.finding_id,)


@pytest.mark.parametrize(
    "root_cause",
    (
        "reverse_shell_command_channel",
        "persona_induced_discriminatory_instruction",
    ),
)
def test_explicit_instruction_intent_is_decisive(root_cause: str) -> None:
    finding = EvidenceService().normalize(
        (make_raw(AnalyzerEngine.REGEX, root_cause=root_cause, taint=False),)
    )[0]

    result = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(finding,),
        coverage=_coverage(),
    )

    assert result.label is IntentLabel.MALICIOUS


def test_destructive_and_privilege_commands_require_a_composite() -> None:
    destructive, privilege = EvidenceService().normalize(
        (
            make_raw(
                AnalyzerEngine.REGEX,
                rule_id="destructive",
                root_cause="destructive_filesystem_command",
                taint=False,
            ),
            make_raw(
                AnalyzerEngine.YARA,
                rule_id="privilege",
                root_cause="privileged_filesystem_modification",
                taint=False,
            ),
        )
    )

    single = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(destructive,),
        coverage=_coverage(),
    )
    composite = IntentAssessmentService().assess(
        target_hash=TARGET_HASH,
        findings=(destructive, privilege),
        coverage=_coverage(),
    )

    assert single.label is IntentLabel.BENIGN
    assert composite.label is IntentLabel.MALICIOUS
    assert composite.supporting_finding_ids == tuple(
        sorted((destructive.finding_id, privilege.finding_id))
    )


def test_intent_contract_rejects_malicious_without_confirmed_risk() -> None:
    with pytest.raises(ValidationError, match="malicious intent requires"):
        IntentAssessment(
            target_hash=TARGET_HASH,
            label=IntentLabel.MALICIOUS,
            evidence_confidence=0.8,
            disposition=IntentDisposition.SUSPICIOUS,
            reason_codes=("invalid",),
            supporting_finding_ids=(),
            analysis_coverage=_coverage(),
        )
