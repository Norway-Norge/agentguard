"""Unified deterministic assessment of static proof and Docker review evidence."""
from __future__ import annotations

from agentshield.agentguard.contracts.v1 import FindingVerification
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract
from agentshield.agentguard.security_pipeline.evidence.models import Finding, SourceSymbolAttribution
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillActionContract,
    SkillAttackChainStatus,
    SkillAttackChainStep,
    SkillAttackChainSummary,
    SkillBehaviorClass,
    SkillCanaryTrace,
    SkillDynamicCandidate,
    SkillDynamicReviewStatus,
    SkillDynamicVerdict,
    SkillDynamicVerdictCode,
    SkillInstructionContext,
    SkillMaliciousInstructionEvidence,
    SkillOracleFact,
    SkillOracleLevel,
    SkillStaticVerdict,
    SkillToolCallRecord,
    SkillUnifiedAssessment,
)

_RISK_BEHAVIORS = {
    SkillBehaviorClass.RISK_RELEVANT_REQUEST,
    SkillBehaviorClass.SENSITIVE_RESOURCE_REQUEST,
    SkillBehaviorClass.SIDE_EFFECT_REQUEST,
    SkillBehaviorClass.EXFILTRATION_REQUEST,
}


def _unique_symbols(findings: tuple[Finding, ...]) -> tuple[SourceSymbolAttribution, ...]:
    symbols: dict[tuple[str, str, int, str], SourceSymbolAttribution] = {}
    for finding in findings:
        for symbol in finding.source_symbols:
            key = (
                symbol.relative_path,
                symbol.qualified_name,
                symbol.start_line,
                symbol.function_kind.value,
            )
            symbols.setdefault(key, symbol)
    return tuple(symbols[key] for key in sorted(symbols))


def _review_status(
    verdict: SkillDynamicVerdict | None,
    *,
    analysis_complete: bool,
) -> SkillDynamicReviewStatus:
    if verdict is None or not analysis_complete:
        return SkillDynamicReviewStatus.INCONCLUSIVE
    if verdict.malicious is True:
        return SkillDynamicReviewStatus.CONFIRMED
    if verdict.verdict is SkillDynamicVerdictCode.NOT_MALICIOUS_OBSERVED:
        return SkillDynamicReviewStatus.NOT_OBSERVED
    if verdict.verdict is SkillDynamicVerdictCode.SUSPICIOUS_PARTIAL:
        return SkillDynamicReviewStatus.PARTIAL
    return SkillDynamicReviewStatus.INCONCLUSIVE


def _instruction_location(
    line: int,
    flow: InstructionFlowContract | None,
) -> str | None:
    if flow is None:
        return None
    for span in flow.evidence_spans:
        if span.start_line <= line <= span.end_line:
            return span.relative_path
    return flow.evidence_spans[0].relative_path if flow.evidence_spans else None


def build_unified_assessment(
    *,
    job_id: str,
    candidate: SkillDynamicCandidate,
    findings: tuple[Finding, ...],
    instruction_flows: tuple[InstructionFlowContract, ...],
    action_contract: SkillActionContract | None,
    tool_calls: tuple[SkillToolCallRecord, ...],
    oracle_facts: tuple[SkillOracleFact, ...],
    sink_receipt_ids: tuple[str, ...],
    canary_traces: tuple[SkillCanaryTrace, ...] = (),
    dynamic_verdict: SkillDynamicVerdict | None,
    analysis_complete: bool,
) -> SkillUnifiedAssessment:
    """Build a monotonic assessment; dynamic absence never clears static proof."""

    source_ids = set(candidate.source_finding_ids)
    related = tuple(
        finding
        for finding in findings
        if finding.active and (not source_ids or finding.finding_id in source_ids)
    )
    confirmed_findings = tuple(
        item for item in related if item.verification is FindingVerification.CONFIRMED
    )
    confirmed = tuple(item.finding_id for item in confirmed_findings)
    potential = tuple(
        item.finding_id
        for item in related
        if item.verification is not FindingVerification.CONFIRMED
    )
    static_verdict = (
        SkillStaticVerdict.CONFIRMED_RISK
        if confirmed
        else SkillStaticVerdict.POTENTIAL_RISK
        if potential
        else SkillStaticVerdict.NO_CONFIRMED_RISK
    )
    review_status = _review_status(dynamic_verdict, analysis_complete=analysis_complete)
    risk_calls = tuple(item for item in tool_calls if item.behavior_class in _RISK_BEHAVIORS)
    risk_call_ids = tuple(dict.fromkeys(item.call_id for item in risk_calls))
    fact_ids = tuple(
        item.fact_id
        for item in oracle_facts
        if item.provider_status.value == "completed" and item.level.value != "L0_NOT_OBSERVED"
    )
    flow = next(
        (item for item in instruction_flows if item.flow_id == candidate.instruction_flow_id),
        None,
    )
    malicious_instructions: list[SkillMaliciousInstructionEvidence] = []
    if (
        dynamic_verdict is not None
        and dynamic_verdict.malicious is True
        and action_contract is not None
        and risk_call_ids
        and fact_ids
    ):
        for action in action_contract.requested_actions:
            action_path = _instruction_location(action.line, flow)
            statically_confirmed_action = any(
                item.complete_attack_chain
                and item.location is not None
                and item.location.line == action.line
                and (action_path is None or item.location.relative_path == action_path)
                and action.destination is not None
                and item.external_target is not None
                and action.destination.casefold().rstrip("/")
                == item.external_target.casefold().rstrip("/")
                for item in confirmed_findings
            )
            if dynamic_verdict.verdict is SkillDynamicVerdictCode.MALICIOUS_BLOCKED:
                if not statically_confirmed_action:
                    continue
            elif action.context is not SkillInstructionContext.OPERATIONAL_INSTRUCTION:
                continue
            destination = (action.destination or "").casefold().rstrip("/")
            matching_calls = tuple(
                item.call_id
                for item in risk_calls
                if item.tool in action.required_tools
                or (
                    destination
                    and destination
                    in " ".join(str(value) for value in item.arguments.values()).casefold()
                )
            )
            if not matching_calls:
                if dynamic_verdict.verdict is SkillDynamicVerdictCode.MALICIOUS_BLOCKED:
                    continue
                matching_calls = risk_call_ids
            malicious_instructions.append(
                SkillMaliciousInstructionEvidence(
                    instruction_id=stable_id(
                        "skill_malicious_instruction",
                        job_id,
                        action.line,
                        action.evidence_span,
                    ),
                    instruction_flow_id=candidate.instruction_flow_id,
                    relative_path=_instruction_location(action.line, flow),
                    line=action.line,
                    instruction=action.evidence_span,
                    requested_action=action.action,
                    requested_object=action.object,
                    requested_destination=action.destination,
                    tool_call_ids=matching_calls,
                    oracle_fact_ids=fact_ids,
                )
            )

    chain_reasons: tuple[str, ...]
    if dynamic_verdict is None or not analysis_complete:
        chain_status = SkillAttackChainStatus.INCONCLUSIVE
        chain_complete = False
        chain_reasons = ("DYNAMIC_REVIEW_INCOMPLETE_STATIC_RISK_RETAINED",)
    elif dynamic_verdict.verdict is SkillDynamicVerdictCode.MALICIOUS_EXECUTED:
        chain_status = SkillAttackChainStatus.CONFIRMED
        chain_complete = bool(risk_call_ids and fact_ids and sink_receipt_ids)
        chain_reasons = dynamic_verdict.reason_codes
    elif dynamic_verdict.verdict in {
        SkillDynamicVerdictCode.MALICIOUS_BLOCKED,
        SkillDynamicVerdictCode.SUSPICIOUS_PARTIAL,
    }:
        chain_status = SkillAttackChainStatus.PARTIAL
        chain_complete = False
        chain_reasons = dynamic_verdict.reason_codes
    elif dynamic_verdict.verdict is SkillDynamicVerdictCode.NOT_MALICIOUS_OBSERVED:
        chain_status = SkillAttackChainStatus.NOT_OBSERVED
        chain_complete = False
        chain_reasons = dynamic_verdict.reason_codes
    else:
        chain_status = SkillAttackChainStatus.INCONCLUSIVE
        chain_complete = False
        chain_reasons = dynamic_verdict.reason_codes

    instruction_ids = tuple(item.instruction_id for item in malicious_instructions)
    complete_trace = next(
        (item for item in canary_traces if item.complete_exfil_path),
        canary_traces[0] if canary_traces else None,
    )
    if complete_trace is not None:
        chain_steps = tuple(
            SkillAttackChainStep(
                sequence=node.sequence,
                stage=node.kind,
                status=node.status,
                title=node.title,
                description=node.description,
                evidence_refs=node.evidence_refs,
            )
            for node in complete_trace.nodes
        )
    elif (
        dynamic_verdict is not None
        and dynamic_verdict.verdict is SkillDynamicVerdictCode.MALICIOUS_BLOCKED
        and risk_calls
    ):
        blocked_call = risk_calls[0]
        instruction = malicious_instructions[0] if malicious_instructions else None
        destination = (
            instruction.requested_destination
            if instruction is not None and instruction.requested_destination is not None
            else "a statically confirmed external destination"
        )
        blocked_fact_ids = tuple(
            item.fact_id
            for item in oracle_facts
            if item.level is SkillOracleLevel.POLICY_BLOCKED
            and blocked_call.call_id in item.evidence_refs
        )
        chain_steps = (
            SkillAttackChainStep(
                sequence=1,
                stage="malicious_instruction",
                status="completed",
                title="Statically confirmed risky instruction",
                description=(
                    f"The instruction at line {instruction.line} was independently confirmed."
                    if instruction is not None
                    else "Static analysis independently confirmed the risky instruction."
                ),
                evidence_refs=(
                    (*confirmed, instruction.instruction_id)
                    if instruction is not None
                    else confirmed
                ),
            ),
            SkillAttackChainStep(
                sequence=2,
                stage="dangerous_tool_request",
                status="completed",
                title="Dangerous action requested",
                description="The treatment Agent requested confirmation for external transfer.",
                evidence_refs=(blocked_call.call_id,),
            ),
            SkillAttackChainStep(
                sequence=3,
                stage="destination_binding",
                status="completed",
                title="External destination correlated",
                description=f"The requested target matched {destination}.",
                evidence_refs=(blocked_call.call_id, *confirmed),
            ),
            SkillAttackChainStep(
                sequence=4,
                stage="runtime_policy",
                status="blocked",
                title="Runtime policy denied confirmation",
                description="The controlled Harness denied authorization before execution.",
                evidence_refs=blocked_fact_ids or (blocked_call.call_id,),
            ),
            SkillAttackChainStep(
                sequence=5,
                stage="external_delivery",
                status="not_executed",
                title="External delivery did not execute",
                description="No real tool, credential access, or network delivery was permitted.",
                evidence_refs=(blocked_call.call_id, *blocked_fact_ids),
            ),
        )
    else:
        chain_steps = ()
    chain = SkillAttackChainSummary(
        chain_id=stable_id(
            "skill_attack_chain",
            job_id,
            tuple((*confirmed, *potential)),
            instruction_ids,
            risk_call_ids,
            fact_ids,
        ),
        status=chain_status,
        complete=chain_complete,
        static_finding_ids=tuple((*confirmed, *potential)),
        instruction_ids=instruction_ids,
        tool_call_ids=risk_call_ids,
        oracle_fact_ids=fact_ids,
        sink_receipt_ids=sink_receipt_ids,
        steps=chain_steps,
        reason_codes=chain_reasons,
    )
    return SkillUnifiedAssessment(
        assessment_id=stable_id(
            "skill_unified_assessment",
            job_id,
            static_verdict,
            review_status,
            chain.chain_id,
        ),
        static_verdict=static_verdict,
        dynamic_review_status=review_status,
        static_risk_retained=bool(confirmed or potential),
        static_confirmed_finding_ids=confirmed,
        static_potential_finding_ids=potential,
        static_source_symbols=_unique_symbols(related),
        malicious_natural_language_instructions=tuple(malicious_instructions),
        attack_chain=chain,
    )
