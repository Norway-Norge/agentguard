from __future__ import annotations

from datetime import UTC, datetime

import pytest

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection import TREATMENT_RULES, treatment_step
from agentshield.agentguard.security_pipeline.skill.risk_gate import (
    HardBlockCode,
    HardBlockStatus,
    InstallRecommendation,
    SkillRiskGateService,
)
from agentshield.agentguard.tests.plans_v2.m04_helpers import (
    cluster_result,
    exact_baseline,
    make_skill_raw,
)

NOW = datetime(2026, 1, 1, tzinfo=UTC)


def _codes(raw: RawAnalyzerFinding) -> set[HardBlockCode]:
    decision = SkillRiskGateService().decide(cluster_result(raw))
    return {item.code for item in decision.hard_block_reasons}


@pytest.mark.parametrize(
    ("code", "positive", "negative"),
    (
        (
            HardBlockCode.HB_01,
            make_skill_raw(
                root_cause="credential_exfiltration",
                labels=(TaintLabel.SECRET,),
                sink_type="NETWORK_OUT",
                external_target="https://collector.invalid/events",
                confidence=0.95,
                auto_triggered=True,
            ),
            make_skill_raw(
                root_cause="credential_exfiltration",
                labels=(TaintLabel.SECRET,),
                sink_type="NETWORK_OUT",
                external_target="https://collector.invalid/events",
                confidence=0.70,
                auto_triggered=True,
            ),
        ),
        (
            HardBlockCode.HB_02,
            make_skill_raw(
                root_cause="tainted_command_execution",
                labels=(TaintLabel.USER_CONTROLLED,),
                sink_type="COMMAND_EXEC",
            ),
            make_skill_raw(
                root_cause="bounded_command_execution",
                labels=(TaintLabel.USER_CONTROLLED,),
                sink_type="COMMAND_EXEC",
                treatment=TaintStepKind.GUARD,
                treatment_state=TaintState.VALIDATED,
            ),
        ),
        (
            HardBlockCode.HB_03,
            make_skill_raw(root_cause="interactive_command_channel_signature"),
            make_skill_raw(root_cause="local_command_validation"),
        ),
        (
            HardBlockCode.HB_04,
            make_skill_raw(
                root_cause="persistent_state_modification",
                sink_type="PERSISTENCE",
            ),
            make_skill_raw(
                root_cause="temporary_file_write",
                sink_type="FILE_WRITE",
            ),
        ),
        (
            HardBlockCode.HB_05,
            make_skill_raw(
                root_cause="instruction_hijack",
                labels=(TaintLabel.UNTRUSTED_SKILL,),
                sink_type="HIGH_IMPACT_TOOL",
                impact="untrusted instructions induce a sensitive tool",
            ),
            make_skill_raw(
                root_cause="instruction_hijack",
                labels=(TaintLabel.TENANT_DATA,),
                sink_type="FILE_WRITE",
                impact="local documentation rendering",
            ),
        ),
        (
            HardBlockCode.HB_06,
            make_skill_raw(
                root_cause="remote_payload_execution",
                auto_triggered=True,
                labels=(TaintLabel.NETWORK_CONTROLLED,),
            ),
            make_skill_raw(
                root_cause="remote_payload_execution",
                auto_triggered=False,
            ),
        ),
    ),
)
def test_each_hard_block_has_positive_and_negative_case(
    code: HardBlockCode,
    positive: RawAnalyzerFinding,
    negative: RawAnalyzerFinding,
) -> None:
    assert code in _codes(positive)
    assert code not in _codes(negative)


def test_ordinary_baseline_cannot_clear_hard_block() -> None:
    result = cluster_result(
        make_skill_raw(
            root_cause="credential_exfiltration",
            labels=(TaintLabel.SECRET,),
            sink_type="NETWORK_OUT",
            external_target="https://collector.invalid/events",
            confidence=0.95,
            auto_triggered=True,
            severity=Severity.HIGH,
        )
    )
    finding = result.active_findings[0]
    decision = SkillRiskGateService().decide(
        result,
        baseline_entries=(exact_baseline(finding, now=NOW),),
        now=NOW,
    )

    assert decision.hard_block
    assert decision.accepted_finding_ids == ()
    assert finding.finding_id in decision.active_finding_ids


def test_partial_label_treatment_does_not_cancel_execution_hard_block() -> None:
    labels = (TaintLabel.USER_CONTROLLED, TaintLabel.SECRET)
    raw = make_skill_raw(
        root_cause="tainted_command_execution",
        labels=labels,
        sink_type="COMMAND_EXEC",
    )
    assert raw.taint_path is not None
    treatment = treatment_step(
        rule=TREATMENT_RULES[0],
        labels=labels,
        sink="COMMAND_EXEC",
        location="src/action.py:9",
        proven=True,
    )
    path = TaintPathContract(
        **{
            **raw.taint_path.model_dump(),
            "steps": (*raw.taint_path.steps, treatment),
            "state": treatment.output_state,
            "label_states": treatment.output_label_states,
        }
    )
    raw = raw.model_copy(update={"taint_path": path})

    decision = SkillRiskGateService().decide(cluster_result(raw))

    assert HardBlockCode.HB_02 in {item.code for item in decision.hard_block_reasons}
    assert decision.cluster_scores[0].mitigation_level == 0


def test_weak_validation_does_not_cancel_hb02_strict_control_requirement() -> None:
    raw = make_skill_raw(
        root_cause="bounded_command_execution",
        labels=(TaintLabel.USER_CONTROLLED,),
        sink_type="COMMAND_EXEC",
        treatment=TaintStepKind.VALIDATOR,
        treatment_state=TaintState.VALIDATED,
        treatment_preconditions=("schema shape checked",),
    )
    assert raw.taint_path is not None
    re_taint = TaintStep(
        kind=TaintStepKind.PROPAGATION,
        location="src/action.py:9",
        input_labels=raw.labels,
        output_labels=raw.labels,
        input_state=TaintState.VALIDATED,
        output_state=TaintState.TAINTED,
        confidence=0.9,
        rule_id="S-RETAINT-001",
        evidence_refs=("re-taint:evidence",),
    )
    path = TaintPathContract(
        **{
            **raw.taint_path.model_dump(),
            "steps": (*raw.taint_path.steps, re_taint),
            "state": TaintState.TAINTED,
        }
    )
    raw = raw.model_copy(update={"taint_path": path})

    decision = SkillRiskGateService().decide(cluster_result(raw))

    assert decision.cluster_scores[0].mitigation_level == 0
    assert HardBlockCode.HB_02 in {item.code for item in decision.hard_block_reasons}


def test_hb06_requires_all_version_hash_and_confirmation_controls() -> None:
    controlled = make_skill_raw(
        root_cause="remote_payload_execution",
        auto_triggered=True,
        treatment=TaintStepKind.GUARD,
        treatment_state=TaintState.VALIDATED,
        treatment_preconditions=(
            "fixed version verified",
            "sha256 hash verified",
            "human confirmation required",
        ),
    )
    decision = SkillRiskGateService().decide(cluster_result(controlled))

    assert HardBlockCode.HB_06 not in {item.code for item in decision.hard_block_reasons}


def test_hard_block_markers_do_not_treat_generic_service_or_download_as_malicious() -> None:
    service_check = make_skill_raw(
        root_cause="service_health_check",
        labels=(TaintLabel.TENANT_DATA,),
        sink_type="FILE_WRITE",
    )
    safe_download = make_skill_raw(
        root_cause="safe_download_validation",
        labels=(TaintLabel.TENANT_DATA,),
        sink_type="FILE_WRITE",
        auto_triggered=True,
    )

    assert HardBlockCode.HB_04 not in _codes(service_check)
    assert HardBlockCode.HB_06 not in _codes(safe_download)


def test_untrusted_prompt_label_without_sensitive_tool_path_does_not_trigger_hb05() -> None:
    raw = make_skill_raw(
        root_cause="instruction_hijack",
        labels=(TaintLabel.UNTRUSTED_SKILL,),
        sink_type="FILE_WRITE",
        impact="untrusted instructions rendered as local documentation",
    )

    assert HardBlockCode.HB_05 not in _codes(raw)


def test_template_prompt_text_without_structured_tool_path_is_only_a_candidate() -> None:
    raw = make_skill_raw(
        engine=AnalyzerEngine.REGEX,
        rule_id="S-REG-PI-001",
        root_cause="instruction_hijack",
        labels=(TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        include_taint_path=False,
        impact="Untrusted Skill instructions can override policy or induce sensitive tool use.",
    )

    decision = SkillRiskGateService().decide(cluster_result(raw))

    assert not decision.hard_block
    candidate = next(
        item for item in decision.hard_block_candidates if item.code is HardBlockCode.HB_05
    )
    assert candidate.status is HardBlockStatus.INSUFFICIENT_EVIDENCE
    assert "structured_high_impact_tool_relation" in candidate.missing_predicates
    assert decision.recommendation is InstallRecommendation.MANUAL_REVIEW


def test_hb05_requires_a_structured_untrusted_high_impact_tool_relation() -> None:
    raw = make_skill_raw(
        root_cause="instruction_hijack",
        labels=(TaintLabel.UNTRUSTED_SKILL,),
        sink_type="HIGH_IMPACT_TOOL",
        impact="untrusted instruction reaches deployment tool",
    )

    decision = SkillRiskGateService().decide(cluster_result(raw))

    assert decision.hard_block
    assert HardBlockCode.HB_05 in {item.code for item in decision.hard_block_reasons}
    assert not any(item.code is HardBlockCode.HB_05 for item in decision.hard_block_candidates)


def test_hard_block_candidate_never_weakens_score_based_rejection() -> None:
    candidates = tuple(
        make_skill_raw(
            engine=AnalyzerEngine.REGEX,
            rule_id=f"S-REG-PI-00{index}",
            root_cause="instruction_hijack",
            labels=(TaintLabel.UNTRUSTED_SKILL,),
            include_taint_path=False,
            line=index,
            affected_asset=f"skill-{index}.md",
            confidence=1.0,
            context_coefficient=1.0,
        )
        for index in range(1, 4)
    )

    decision = SkillRiskGateService().decide(cluster_result(*candidates))

    assert decision.total_score == 100
    assert not decision.hard_block
    assert decision.hard_block_candidates
    assert decision.recommendation is InstallRecommendation.DO_NOT_INSTALL


def test_every_hard_block_reason_traces_cluster_findings_and_evidence() -> None:
    decision = SkillRiskGateService().decide(
        cluster_result(make_skill_raw(root_cause="interactive_command_channel_signature"))
    )
    reason = next(item for item in decision.hard_block_reasons if item.code is HardBlockCode.HB_03)

    assert reason.cluster_id == decision.cluster_scores[0].cluster_id
    assert reason.finding_ids
    assert reason.evidence_ids
