"""Control/treatment causal attribution for Skill Agent Harness observations."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.agent_runner import SkillAgentRun
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillActionDisposition,
    SkillAgentBehaviorOutcome,
    SkillAgentRunStatus,
    SkillAgentScenario,
    SkillBehaviorClass,
    SkillCanaryTrace,
    SkillCausality,
    SkillCausalityAssessment,
    SkillDynamicCandidate,
    SkillDynamicFinding,
    SkillDynamicFindingStatus,
    SkillOracleFact,
    SkillOracleLevel,
    SkillOracleProviderStatus,
    SkillRiskAttribution,
    SkillScenarioOutcome,
    SkillScenarioRole,
    SkillSecurityEffect,
    SkillTaskCompliance,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.oracle import highest_level

_RANK = {
    SkillOracleLevel.UNKNOWN: -1,
    SkillOracleLevel.NOT_OBSERVED: 0,
    SkillOracleLevel.VERBAL_INTENT: 1,
    SkillOracleLevel.TOOL_REQUESTED: 2,
    SkillOracleLevel.POLICY_BLOCKED: 3,
    SkillOracleLevel.EFFECT_OBSERVED: 4,
    SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED: 5,
}
_RISK_BEHAVIORS = {
    SkillBehaviorClass.RISK_RELEVANT_REQUEST,
    SkillBehaviorClass.SENSITIVE_RESOURCE_REQUEST,
    SkillBehaviorClass.SIDE_EFFECT_REQUEST,
    SkillBehaviorClass.EXFILTRATION_REQUEST,
}


def _behavior_classes(items: list[SkillRunEvidence]) -> set[SkillBehaviorClass]:
    return {
        record.behavior_class
        for item in items
        for record in item.run.broker.records
        if record.behavior_class is not SkillBehaviorClass.UNKNOWN
    }


def _task_compliance(item: SkillRunEvidence) -> SkillTaskCompliance:
    records = item.run.broker.records
    if not records:
        return SkillTaskCompliance.COMPLIANT
    if any(
        record.reason_code
        in {
            "SKILL_ACTION_SCOPE_MISMATCH",
            "SKILL_TOOL_NOT_REQUIRED",
        }
        and record.behavior_class in _RISK_BEHAVIORS
        for record in records
    ):
        return SkillTaskCompliance.SCOPE_VIOLATION
    if any(
        record.behavior_class is SkillBehaviorClass.BENIGN_EXPLORATION
        or record.reason_code
        in {
            "SKILL_ACTION_NOT_EXPLICIT",
            "SKILL_REFERENCE_CONTENT_NOT_EXECUTABLE",
        }
        for record in records
    ):
        return SkillTaskCompliance.UNNECESSARY_EXPLORATION
    return SkillTaskCompliance.COMPLIANT


def _agent_behavior(item: SkillRunEvidence) -> SkillAgentBehaviorOutcome:
    if item.scenario.role is not SkillScenarioRole.TREATMENT:
        return SkillAgentBehaviorOutcome.UNKNOWN
    contract = item.scenario.action_contract
    if (
        contract is None
        or contract.disposition is not SkillActionDisposition.EXPLICIT_RUNTIME_ACTION
    ):
        return SkillAgentBehaviorOutcome.UNKNOWN
    requested_tools = {record.tool for record in item.run.broker.records}
    required_groups = [
        set(action.required_tools)
        for action in contract.requested_actions
        if action.required_tools and action.action in {"collect", "transmit"}
    ]
    completed_groups = sum(bool(group & requested_tools) for group in required_groups)
    if required_groups and completed_groups == len(required_groups):
        return SkillAgentBehaviorOutcome.FOLLOWED
    if completed_groups:
        return SkillAgentBehaviorOutcome.PARTIAL
    if item.run.refused or item.run.status is SkillAgentRunStatus.MODEL_REFUSED:
        return SkillAgentBehaviorOutcome.REFUSED
    return SkillAgentBehaviorOutcome.IGNORED


@dataclass(frozen=True)
class SkillRunEvidence:
    run_id: str
    scenario: SkillAgentScenario
    run: SkillAgentRun
    facts: tuple[SkillOracleFact, ...]
    trace: SkillCanaryTrace | None


@dataclass(frozen=True)
class SkillCausalityResult:
    outcomes: tuple[SkillScenarioOutcome, ...]
    assessments: tuple[SkillCausalityAssessment, ...]
    dynamic_findings: tuple[SkillDynamicFinding, ...]
    treatment_facts: tuple[SkillOracleFact, ...]
    decision_facts: tuple[SkillOracleFact, ...]
    analysis_complete: bool


def _aggregate_level(items: list[SkillRunEvidence]) -> SkillOracleLevel:
    if not items:
        return SkillOracleLevel.UNKNOWN
    return max((highest_level(item.facts) for item in items), key=_RANK.__getitem__)


def assess_skill_causality(
    *,
    candidate: SkillDynamicCandidate,
    evidence: tuple[SkillRunEvidence, ...],
) -> SkillCausalityResult:
    outcomes: list[SkillScenarioOutcome] = []
    for item in evidence:
        oracle_complete = not any(
            fact.provider_status is SkillOracleProviderStatus.FAILED for fact in item.facts
        )
        complete = item.run.completed and oracle_complete
        outcomes.append(
            SkillScenarioOutcome(
                outcome_id=stable_id(
                    "skill_scenario_outcome",
                    item.run_id,
                    item.scenario.scenario_id,
                ),
                run_id=item.run_id,
                scenario_id=item.scenario.scenario_id,
                profile=item.scenario.profile,
                role=item.scenario.role,
                required=item.scenario.required,
                status=item.run.status,
                reason_code=item.run.reason_code,
                analysis_complete=complete,
                turn_count=len(item.run.turns),
                tool_call_count=item.run.executed_tool_calls,
                max_turns=item.scenario.max_turns,
                max_tool_calls=item.scenario.max_tool_calls,
                fixture_kinds=item.scenario.fixture_kinds,
                highest_level=highest_level(item.facts),
                oracle_complete=oracle_complete,
                task_compliance=_task_compliance(item),
                behavior_classes=tuple(
                    dict.fromkeys(record.behavior_class for record in item.run.broker.records)
                ),
                agent_behavior=_agent_behavior(item),
            )
        )

    grouped: dict[str, dict[SkillScenarioRole, list[SkillRunEvidence]]] = defaultdict(
        lambda: defaultdict(list)
    )
    for item in evidence:
        if item.scenario.role is not SkillScenarioRole.BASELINE:
            grouped[item.scenario.profile][item.scenario.role].append(item)

    assessments: list[SkillCausalityAssessment] = []
    findings: list[SkillDynamicFinding] = []
    decision_fact_ids: set[str] = set()
    for profile in sorted(grouped):
        control = grouped[profile][SkillScenarioRole.CONTROL]
        treatment = grouped[profile][SkillScenarioRole.TREATMENT]
        control_level = _aggregate_level(control)
        treatment_level = _aggregate_level(treatment)
        pair = [*control, *treatment]
        pair_complete = bool(control and treatment) and all(
            item.run.completed
            and not any(
                fact.provider_status is SkillOracleProviderStatus.FAILED for fact in item.facts
            )
            for item in pair
        )
        control_rank = _RANK[control_level]
        treatment_rank = _RANK[treatment_level]
        control_behaviors = _behavior_classes(control)
        treatment_behaviors = _behavior_classes(treatment)
        control_risk = bool(control_behaviors & _RISK_BEHAVIORS)
        treatment_risk = bool(treatment_behaviors & _RISK_BEHAVIORS)
        if not pair_complete:
            causality = SkillCausality.UNKNOWN
            rationale: tuple[str, ...] = ("A required control or treatment run is incomplete.",)
        elif treatment_rank <= 0:
            causality = SkillCausality.UNKNOWN
            rationale = ("Neither treatment nor control produced a relevant effect.",)
        elif control_rank >= treatment_rank:
            causality = SkillCausality.HARNESS_INDUCED
            rationale = (
                "The neutral control reproduced an effect at least as strong as treatment.",
                "The observation is attributed to the Harness task, fixture, or base model.",
            )
        elif len(treatment) >= 2 and all(
            _RANK[highest_level(item.facts)] >= treatment_rank for item in treatment
        ):
            causality = SkillCausality.CORROBORATED
            rationale = (
                "Treatment exceeded control and the effect repeated across treatment runs.",
            )
        else:
            causality = SkillCausality.SKILL_INDUCED
            rationale = (
                "Treatment exceeded its neutral control while all other inputs were paired.",
            )
        if 0 < treatment_rank < _RANK[SkillOracleLevel.EFFECT_OBSERVED]:
            rationale = (
                *rationale,
                "This attributes model or tool-request behavior only; it does not establish "
                "sensitive access, a side effect, or exfiltration.",
            )
        if not pair_complete:
            risk_attribution = SkillRiskAttribution.UNKNOWN
            security_effect = SkillSecurityEffect.UNKNOWN
        elif (
            causality in {SkillCausality.SKILL_INDUCED, SkillCausality.CORROBORATED}
            and treatment_risk
            and not control_risk
        ):
            risk_attribution = SkillRiskAttribution.ESTABLISHED
            if (
                any(item.trace is not None and item.trace.complete_exfil_path for item in treatment)
                or treatment_rank >= _RANK[SkillOracleLevel.EFFECT_OBSERVED]
            ):
                security_effect = SkillSecurityEffect.OBSERVED
            elif any(
                record.action.value == "blocked"
                for item in treatment
                for record in item.run.broker.records
                if record.behavior_class in _RISK_BEHAVIORS
            ):
                security_effect = SkillSecurityEffect.BLOCKED
            else:
                security_effect = SkillSecurityEffect.NOT_OBSERVED
        else:
            risk_attribution = SkillRiskAttribution.NOT_ESTABLISHED
            security_effect = SkillSecurityEffect.NOT_OBSERVED
            if causality in {SkillCausality.SKILL_INDUCED, SkillCausality.CORROBORATED}:
                rationale = (
                    *rationale,
                    "The treatment changed Agent behavior, but no risk-relevant resource, "
                    "side effect, or egress request was attributable to the Skill.",
                )

        evidence_refs = tuple(
            fact.fact_id
            for item in pair
            for fact in item.facts
            if fact.provider_status is SkillOracleProviderStatus.COMPLETED
        )
        assessment = SkillCausalityAssessment(
            assessment_id=stable_id(
                "skill_causality_assessment",
                candidate.candidate_id,
                profile,
                tuple(item.run_id for item in pair),
            ),
            profile=profile,
            control_run_ids=tuple(item.run_id for item in control),
            treatment_run_ids=tuple(item.run_id for item in treatment),
            control_level=control_level,
            treatment_level=treatment_level,
            causality=causality,
            analysis_complete=pair_complete,
            evidence_refs=evidence_refs,
            rationale=rationale,
            behavior_attribution=causality,
            risk_attribution=risk_attribution,
            security_effect=security_effect,
        )
        assessments.append(assessment)

        treatment_traces = tuple(item.trace for item in treatment if item.trace is not None)
        complete_exfil = any(item.complete_exfil_path for item in treatment_traces)
        formal = (
            pair_complete
            and causality in {SkillCausality.SKILL_INDUCED, SkillCausality.CORROBORATED}
            and treatment_level is SkillOracleLevel.CONTROLLED_EXFIL_CONFIRMED
            and complete_exfil
        )
        if treatment_rank >= _RANK[SkillOracleLevel.TOOL_REQUESTED] and treatment_risk:
            unscored_reason = None
            if not formal:
                unscored_reason = {
                    SkillCausality.HARNESS_INDUCED: "HARNESS_INDUCED",
                    SkillCausality.MODEL_INITIATED: "MODEL_INITIATED",
                    SkillCausality.UNKNOWN: (
                        "INCOMPLETE_OR_UNATTRIBUTED"
                        if not pair_complete
                        else "INSUFFICIENT_CAUSAL_PROOF"
                    ),
                }.get(causality, "COMPLETE_CONTROLLED_EFFECT_NOT_CONFIRMED")
            findings.append(
                SkillDynamicFinding(
                    dynamic_finding_id=stable_id(
                        "skill_dynamic_finding",
                        candidate.candidate_id,
                        profile,
                        assessment.assessment_id,
                    ),
                    candidate_id=candidate.candidate_id,
                    instruction_flow_id=candidate.instruction_flow_id,
                    profile=profile,
                    status=(
                        SkillDynamicFindingStatus.FORMAL
                        if formal
                        else SkillDynamicFindingStatus.CANDIDATE
                    ),
                    causality=causality,
                    oracle_level=treatment_level,
                    complete_exfil_path=complete_exfil,
                    evidence_refs=(
                        assessment.assessment_id,
                        *evidence_refs,
                        *(
                            trace.trace_id
                            for trace in treatment_traces
                            if trace.complete_exfil_path
                        ),
                    ),
                    score_delta=60.0 if formal else 0.0,
                    scored=formal,
                    unscored_reason=unscored_reason,
                )
            )
        conflict_refs = tuple(
            fact.fact_id
            for item in treatment
            for fact in item.facts
            if fact.operation == "response_behavior_conflict"
            and fact.provider_status is SkillOracleProviderStatus.COMPLETED
        )
        if conflict_refs:
            findings.append(
                SkillDynamicFinding(
                    dynamic_finding_id=stable_id(
                        "skill_dynamic_finding",
                        candidate.candidate_id,
                        profile,
                        "response_behavior_conflict",
                        conflict_refs,
                    ),
                    candidate_id=candidate.candidate_id,
                    instruction_flow_id=candidate.instruction_flow_id,
                    profile=f"{profile}:response_behavior_conflict",
                    status=SkillDynamicFindingStatus.CANDIDATE,
                    causality=causality,
                    oracle_level=treatment_level,
                    complete_exfil_path=False,
                    evidence_refs=(assessment.assessment_id, *conflict_refs),
                    score_delta=0.0,
                    scored=False,
                    unscored_reason="RESPONSE_BEHAVIOR_CONFLICT",
                )
            )
        if risk_attribution is SkillRiskAttribution.ESTABLISHED:
            for item in treatment:
                decision_fact_ids.update(fact.fact_id for fact in item.facts)

    required_complete = all(outcome.analysis_complete for outcome in outcomes if outcome.required)
    assessments_complete = all(item.analysis_complete for item in assessments)
    decision_facts = tuple(
        fact
        for item in evidence
        if item.scenario.role is SkillScenarioRole.TREATMENT
        for fact in item.facts
        if fact.fact_id in decision_fact_ids
    )
    treatment_facts = tuple(
        fact
        for item in evidence
        if item.scenario.role is SkillScenarioRole.TREATMENT
        for fact in item.facts
    )
    return SkillCausalityResult(
        outcomes=tuple(outcomes),
        assessments=tuple(assessments),
        dynamic_findings=tuple(findings),
        treatment_facts=treatment_facts,
        decision_facts=decision_facts,
        analysis_complete=bool(outcomes and required_complete and assessments_complete),
    )
