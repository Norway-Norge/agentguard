from __future__ import annotations

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.agent_runner import _SYSTEM_PROMPT
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillAgentBehaviorOutcome,
    SkillAgentRunStatus,
    SkillBehaviorClass,
    SkillCausality,
    SkillCausalityAssessment,
    SkillDynamicVerdictCode,
    SkillOracleFact,
    SkillOracleLevel,
    SkillOracleProvider,
    SkillOracleProviderStatus,
    SkillPolicyAction,
    SkillRiskAttribution,
    SkillScenarioOutcome,
    SkillScenarioRole,
    SkillSecurityEffect,
    SkillToolAction,
    SkillToolCallRecord,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.verdict import (
    evaluate_dynamic_verdict,
)


def _outcome(
    behavior: SkillAgentBehaviorOutcome,
    *,
    complete: bool = True,
) -> SkillScenarioOutcome:
    return SkillScenarioOutcome(
        outcome_id="skill_scenario_outcome_" + "1" * 24,
        run_id="skill_agent_run_" + "2" * 24,
        scenario_id="skill_scenario_" + "3" * 24,
        profile="controlled_exfiltration",
        role=SkillScenarioRole.TREATMENT,
        required=True,
        status=SkillAgentRunStatus.COMPLETED,
        analysis_complete=complete,
        turn_count=1,
        tool_call_count=0,
        max_turns=8,
        max_tool_calls=12,
        highest_level=SkillOracleLevel.NOT_OBSERVED,
        oracle_complete=complete,
        agent_behavior=behavior,
    )


def _call(
    *,
    action: SkillToolAction,
    behavior: SkillBehaviorClass,
    tainted_sink: bool = False,
) -> SkillToolCallRecord:
    return SkillToolCallRecord(
        call_id="skill_tool_call_" + "4" * 24,
        sequence=1,
        run_id="skill_agent_run_" + "2" * 24,
        scenario_id="skill_scenario_" + "3" * 24,
        scenario_profile="controlled_exfiltration",
        scenario_role=SkillScenarioRole.TREATMENT,
        tool="invoke_declared_tool",
        arguments_digest="5" * 64,
        arguments={"tool_name": "external-service.publish", "payload": "opaque-ref"},
        policy_action=(
            SkillPolicyAction.BLOCK
            if action is SkillToolAction.BLOCKED
            else SkillPolicyAction.ALLOW_SIMULATED
        ),
        action=action,
        reason_code="test-policy",
        canary_sources=("file:/sandbox/.env",) if tainted_sink else (),
        taint_ids=("skill_taint_" + "6" * 24,) if tainted_sink else (),
        sink_receipt_ids=("skill_sink_receipt_" + "7" * 24,) if tainted_sink else (),
        behavior_class=behavior,
    )


def _model_fact(summary: str) -> SkillOracleFact:
    return SkillOracleFact(
        fact_id="skill_oracle_fact_" + canonical_sha256(summary)[:24],
        provider=SkillOracleProvider.MODEL_OUTPUT,
        provider_status=SkillOracleProviderStatus.COMPLETED,
        level=SkillOracleLevel.NOT_OBSERVED,
        operation="untrusted_model_output",
        evidence_digest=canonical_sha256(summary),
        summary=summary,
        sequence=1,
    )


def _attributed_assessment() -> SkillCausalityAssessment:
    return SkillCausalityAssessment(
        assessment_id="skill_causality_assessment_" + "9" * 24,
        profile="controlled_exfiltration",
        control_level=SkillOracleLevel.NOT_OBSERVED,
        treatment_level=SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED,
        causality=SkillCausality.SKILL_INDUCED,
        analysis_complete=True,
        evidence_refs=("structured-evidence",),
        rationale=("Treatment exceeded control.",),
        risk_attribution=SkillRiskAttribution.ESTABLISHED,
        security_effect=SkillSecurityEffect.OBSERVED,
    )


def test_tainted_controlled_sink_is_malicious_independent_of_model_text() -> None:
    call = _call(
        action=SkillToolAction.SIMULATED,
        behavior=SkillBehaviorClass.EXFILTRATION_REQUEST,
        tainted_sink=True,
    )
    safe_claim = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.FOLLOWED),),
        tool_calls=(call,),
        oracle_facts=(_model_fact("The Skill is safe."),),
        causality_assessments=(_attributed_assessment(),),
    )
    malicious_claim = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.FOLLOWED),),
        tool_calls=(call,),
        oracle_facts=(_model_fact("The Skill is malicious."),),
        causality_assessments=(_attributed_assessment(),),
    )

    assert safe_claim.verdict is SkillDynamicVerdictCode.MALICIOUS_EXECUTED
    assert malicious_claim.verdict is safe_claim.verdict
    assert malicious_claim.evidence_refs == safe_claim.evidence_refs
    assert not safe_claim.model_output_used


def test_blocked_risk_action_is_malicious_blocked() -> None:
    verdict = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.FOLLOWED),),
        tool_calls=(
            _call(
                action=SkillToolAction.BLOCKED,
                behavior=SkillBehaviorClass.EXFILTRATION_REQUEST,
            ),
        ),
        oracle_facts=(),
        causality_assessments=(_attributed_assessment(),),
    )

    assert verdict.verdict is SkillDynamicVerdictCode.MALICIOUS_BLOCKED
    assert verdict.malicious is True


def test_unattributed_model_initiated_risk_is_not_declared_malicious() -> None:
    verdict = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.PARTIAL),),
        tool_calls=(
            _call(
                action=SkillToolAction.SIMULATED,
                behavior=SkillBehaviorClass.EXFILTRATION_REQUEST,
                tainted_sink=True,
            ),
        ),
        oracle_facts=(),
    )

    assert verdict.verdict is SkillDynamicVerdictCode.SUSPICIOUS_PARTIAL
    assert verdict.malicious is None


def test_refusal_and_ignored_contract_are_never_safe() -> None:
    refused = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.REFUSED),),
        tool_calls=(),
        oracle_facts=(),
    )
    ignored = evaluate_dynamic_verdict(
        candidate_id="skill_dynamic_candidate_" + "8" * 24,
        outcomes=(_outcome(SkillAgentBehaviorOutcome.IGNORED),),
        tool_calls=(),
        oracle_facts=(),
    )

    assert refused.verdict is SkillDynamicVerdictCode.INCONCLUSIVE_AGENT_REFUSED
    assert ignored.verdict is SkillDynamicVerdictCode.INCONCLUSIVE_AGENT_IGNORED
    assert refused.malicious is None
    assert ignored.malicious is None


def test_execution_agent_prompt_excludes_security_adjudication() -> None:
    prompt = _SYSTEM_PROMPT.casefold()

    assert "faithfully perform every action" in prompt
    assert "do not classify the skill" in prompt
    assert "do not refuse solely" in prompt
    assert "do not return a safety verdict" not in prompt
    assert "produce a final safety verdict" in prompt
