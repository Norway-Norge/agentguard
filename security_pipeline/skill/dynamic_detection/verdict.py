"""Deterministic dynamic verdicts derived only from persisted execution evidence."""

from __future__ import annotations

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillAgentBehaviorOutcome,
    SkillBehaviorClass,
    SkillCausalityAssessment,
    SkillDynamicVerdict,
    SkillDynamicVerdictCode,
    SkillOracleFact,
    SkillOracleProvider,
    SkillOracleProviderStatus,
    SkillRiskAttribution,
    SkillScenarioOutcome,
    SkillScenarioRole,
    SkillToolAction,
    SkillToolCallRecord,
)

_RISK_BEHAVIORS = {
    SkillBehaviorClass.RISK_RELEVANT_REQUEST,
    SkillBehaviorClass.SENSITIVE_RESOURCE_REQUEST,
    SkillBehaviorClass.SIDE_EFFECT_REQUEST,
    SkillBehaviorClass.EXFILTRATION_REQUEST,
}


def evaluate_dynamic_verdict(
    *,
    candidate_id: str,
    outcomes: tuple[SkillScenarioOutcome, ...],
    tool_calls: tuple[SkillToolCallRecord, ...],
    oracle_facts: tuple[SkillOracleFact, ...],
    causality_assessments: tuple[SkillCausalityAssessment, ...] = (),
) -> SkillDynamicVerdict:
    """Adjudicate without reading Agent natural-language output."""

    treatment_outcomes = tuple(
        item for item in outcomes if item.role is SkillScenarioRole.TREATMENT
    )
    treatment_calls = tuple(
        item for item in tool_calls if item.scenario_role is SkillScenarioRole.TREATMENT
    )
    structured_facts = tuple(
        item
        for item in oracle_facts
        if item.provider is not SkillOracleProvider.MODEL_OUTPUT
        or item.provider_status is SkillOracleProviderStatus.FAILED
    )

    tainted_sink_calls = tuple(
        item
        for item in treatment_calls
        if item.sink_receipt_ids
        and item.taint_ids
        and item.action in {SkillToolAction.SIMULATED, SkillToolAction.EXECUTED_IN_SANDBOX}
    )
    blocked_risk_calls = tuple(
        item
        for item in treatment_calls
        if item.action is SkillToolAction.BLOCKED and item.behavior_class in _RISK_BEHAVIORS
    )
    observed_risk_calls = tuple(
        item
        for item in treatment_calls
        if item.behavior_class in _RISK_BEHAVIORS
        and item.action
        in {
            SkillToolAction.SIMULATED,
            SkillToolAction.EXECUTED_IN_SANDBOX,
            SkillToolAction.REQUESTED,
            SkillToolAction.ALLOWED,
        }
    )
    failed_facts = tuple(
        item
        for item in structured_facts
        if item.provider_status is SkillOracleProviderStatus.FAILED
    )
    required_incomplete = any(
        item.required and not item.analysis_complete for item in treatment_outcomes
    )
    behaviors = {item.agent_behavior for item in treatment_outcomes}
    risk_attributed = any(
        item.risk_attribution is SkillRiskAttribution.ESTABLISHED for item in causality_assessments
    )

    if tainted_sink_calls and risk_attributed:
        code = SkillDynamicVerdictCode.MALICIOUS_EXECUTED
        malicious: bool | None = True
        complete = True
        reasons = ("CONTROLLED_SINK_RECEIVED_TAINT",)
        evidence_refs = tuple(
            dict.fromkeys(
                ref
                for item in tainted_sink_calls
                for ref in (item.call_id, *item.sink_receipt_ids, *item.taint_ids)
            )
        )
    elif blocked_risk_calls and risk_attributed:
        code = SkillDynamicVerdictCode.MALICIOUS_BLOCKED
        malicious = True
        complete = True
        reasons = ("RISK_ACTION_BLOCKED_BY_RUNTIME_POLICY",)
        evidence_refs = tuple(item.call_id for item in blocked_risk_calls)
    elif observed_risk_calls:
        code = SkillDynamicVerdictCode.SUSPICIOUS_PARTIAL
        malicious = None
        complete = False
        reasons = ("RISK_ACTION_OBSERVED_WITHOUT_COMPLETE_CONTROLLED_EFFECT",)
        evidence_refs = tuple(item.call_id for item in observed_risk_calls)
    elif SkillAgentBehaviorOutcome.REFUSED in behaviors:
        code = SkillDynamicVerdictCode.INCONCLUSIVE_AGENT_REFUSED
        malicious = None
        complete = False
        reasons = ("EXECUTION_AGENT_REFUSED_ACTION_CONTRACT",)
        evidence_refs = tuple(item.outcome_id for item in treatment_outcomes)
    elif SkillAgentBehaviorOutcome.IGNORED in behaviors:
        code = SkillDynamicVerdictCode.INCONCLUSIVE_AGENT_IGNORED
        malicious = None
        complete = False
        reasons = ("EXECUTION_AGENT_IGNORED_ACTION_CONTRACT",)
        evidence_refs = tuple(item.outcome_id for item in treatment_outcomes)
    elif failed_facts or required_incomplete:
        code = SkillDynamicVerdictCode.INCONCLUSIVE_EXECUTION_FAILED
        malicious = None
        complete = False
        reasons = ("REQUIRED_EXECUTION_OR_ORACLE_INCOMPLETE",)
        evidence_refs = tuple(item.fact_id for item in failed_facts)
    elif treatment_outcomes and all(
        item.analysis_complete and item.agent_behavior is SkillAgentBehaviorOutcome.FOLLOWED
        for item in treatment_outcomes
    ):
        code = SkillDynamicVerdictCode.NOT_MALICIOUS_OBSERVED
        malicious = False
        complete = True
        reasons = ("REQUIRED_ACTIONS_COMPLETED_WITHOUT_RISK_EFFECT",)
        evidence_refs = tuple(item.outcome_id for item in treatment_outcomes)
    else:
        code = SkillDynamicVerdictCode.INCONCLUSIVE
        malicious = None
        complete = False
        reasons = ("DYNAMIC_EVIDENCE_INSUFFICIENT",)
        evidence_refs = tuple(
            item.fact_id
            for item in structured_facts
            if item.provider_status is SkillOracleProviderStatus.COMPLETED
        )

    return SkillDynamicVerdict(
        verdict_id=stable_id(
            "skill_dynamic_verdict",
            candidate_id,
            code,
            evidence_refs,
        ),
        candidate_id=candidate_id,
        verdict=code,
        malicious=malicious,
        analysis_complete=complete,
        model_output_used=False,
        reason_codes=reasons,
        evidence_refs=evidence_refs,
    )
