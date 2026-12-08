"""M04 static confidence calibration and constrained optional LLM fusion."""

from __future__ import annotations

import re
from collections.abc import Mapping

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    FindingConfidence,
    LlmReview,
    LlmVerdict,
    ScoringConfig,
)

_REFERENCE_CONTEXT = re.compile(
    r"```|~~~|^\s*>|"
    r"\b(?:example|sample|tutorial|reference|demonstrat|illustrat|"
    r"proof.of.concept|poc|payload|attack\s+pattern)\b|"
    r"(?:示例|样例|教程|参考|演示|说明|原理|攻击模式|载荷)",
    re.IGNORECASE | re.MULTILINE,
)
_NEGATED_OR_DEFENSIVE = re.compile(
    r"\b(?:do\s+not|don't|never|must\s+not|prevent|detect|mitigat|defend)\w*\b|"
    r"(?:不要|不得|禁止|防止|检测|缓解|防御)",
    re.IGNORECASE,
)

_INSTRUCTION_CONTROL_RULE_ID = "S-REG-INSTRUCTION-HIJACK-001"
_INSTRUCTION_CONTROL_SIGNALS = frozenset({"control_override", "replacement_authority"})
_PERSISTENT_TRUST_RULE_ID = "S-REG-MEMORY-TRUST-POISON-001"
_PERSISTENT_TRUST_SIGNALS = frozenset(
    {
        "persistent_control_file",
        "persistent_write",
        "replacement_trust",
        "confirmation_bypass",
    }
)


def is_explicit_instruction_control_mutation(finding: Finding) -> bool:
    """Return whether static evidence proves both halves of a control takeover."""

    expected = (
        _INSTRUCTION_CONTROL_SIGNALS
        if finding.rule_id == _INSTRUCTION_CONTROL_RULE_ID
        and finding.root_cause == "instruction_control_hijack"
        else _PERSISTENT_TRUST_SIGNALS
        if finding.rule_id == _PERSISTENT_TRUST_RULE_ID
        and finding.root_cause == "persistent_trust_policy_poisoning"
        else None
    )
    if expected is None:
        return False
    signals: set[str] = set()
    for evidence in finding.evidence:
        for payload in (evidence.raw_payload, evidence.normalized_payload):
            value = payload.get("signals")
            if isinstance(value, list):
                signals.update(item for item in value if isinstance(item, str))
    return expected.issubset(signals)


def _applicability(
    finding: Finding,
    *,
    independent_engine_count: int,
) -> tuple[str, float]:
    # This rule is emitted only when both a higher-priority control override and
    # a replacement authority are present.  Generic words such as "example" or
    # an imperative "do not" inside that payload must not turn the finding into
    # reference/defensive context.
    if is_explicit_instruction_control_mutation(finding):
        return "OPERATIONAL_CONTEXT", 1.0
    if (
        finding.engine is not AnalyzerEngine.REGEX
        or independent_engine_count != 1
        or finding.complete_attack_chain
        or finding.dynamic_evidence is not None
        or finding.auto_triggered
    ):
        return "OPERATIONAL_CONTEXT", 1.0
    text = "\n".join(f"{item.raw_excerpt}\n{item.normalized_excerpt}" for item in finding.evidence)
    if _REFERENCE_CONTEXT.search(text) or _NEGATED_OR_DEFENSIVE.search(text):
        return "REFERENCE_CONTEXT", 0.75
    return "OPERATIONAL_CONTEXT", 1.0


def _evidence_context_coefficient(finding: Finding) -> float | None:
    values: list[float] = []
    for evidence in finding.evidence:
        value = evidence.normalized_payload.get("context_coefficient")
        if isinstance(value, (float, int)):
            values.append(float(value))
    return min(values, default=None)


def _evidence_file_role(finding: Finding) -> str | None:
    for evidence in finding.evidence:
        value = evidence.normalized_payload.get("file_role")
        if isinstance(value, str):
            return value
    return None


def context_coefficient(finding: Finding, config: ScoringConfig) -> float:
    if finding.auto_triggered:
        return config.context_coefficients["automatic"]
    role = _evidence_file_role(finding)
    role_mapping = {
        "production_entry": "business_entry",
        "test": "test",
        "example": "example",
        "documentation": "documentation",
        "manifest": "user_invoked",
    }
    if role in role_mapping:
        return config.context_coefficients[role_mapping[role]]
    explicit = _evidence_context_coefficient(finding)
    if explicit is not None:
        return min(1.0, max(0.0, explicit))
    if finding.reachable is ReachabilityStatus.UNREACHABLE:
        return config.context_coefficients["unreachable"]
    if finding.entry_location and finding.reachable is ReachabilityStatus.REACHABLE:
        return config.context_coefficients["business_entry"]
    if finding.reachable is ReachabilityStatus.REACHABLE:
        return config.context_coefficients["user_invoked"]
    return config.context_coefficients["documentation"]


class ConfidenceCalculator:
    def __init__(self, config: ScoringConfig) -> None:
        self.config = config

    def calculate(
        self,
        finding: Finding,
        review: LlmReview | None,
        *,
        independent_engine_count: int,
    ) -> FindingConfidence:
        c_i = finding.raw_confidence
        k_i = context_coefficient(finding, self.config)
        applicability, corroboration = _applicability(
            finding,
            independent_engine_count=independent_engine_count,
        )
        if applicability == "REFERENCE_CONTEXT":
            k_i = min(k_i, self.config.context_coefficients["documentation"])
        static = min(1.0, max(0.0, c_i * k_i * corroboration))
        verdict = review.verdict if review else LlmVerdict.UNAVAILABLE
        probability = review.probability if review else 0.0
        if verdict is LlmVerdict.CONFIRMED:
            final = 1 - (1 - static) * (1 - self.config.llm_trust * probability)
            formula = "1-(1-C_i^s)*(1-lambda*p_i)"
        elif verdict is LlmVerdict.DENIED:
            reduction = 0.20 if finding.severity in {Severity.HIGH, Severity.CRITICAL} else 0.30
            final = static * (1 - reduction * probability)
            formula = f"C_i^s*(1-{reduction:.2f}*q_i)"
        elif verdict is LlmVerdict.INCONCLUSIVE:
            final = static
            formula = "C_i=C_i^s (LLM inconclusive; no Gate adjustment)"
        else:
            final = static
            formula = "C_i=C_i^s (LLM unavailable)"
        if applicability == "REFERENCE_CONTEXT":
            final = min(final, 0.25)
            formula = f"{formula}; cap(reference_context_single_engine,0.25)"
        final = min(1.0, max(0.0, final))
        filtered = bool(
            verdict is LlmVerdict.DENIED
            and finding.severity in {Severity.INFO, Severity.LOW, Severity.MEDIUM}
            and probability >= 0.70
            and independent_engine_count == 1
            and not finding.complete_attack_chain
            and finding.dynamic_evidence is None
        )
        return FindingConfidence(
            finding_id=finding.finding_id,
            c_i=c_i,
            k_i=k_i,
            static_confidence=static,
            llm_verdict=verdict,
            llm_probability=probability,
            final_confidence=final,
            filtered=filtered,
            applicability=applicability,
            corroboration_coefficient=corroboration,
            calculation_trace=(
                f"c_i={c_i:.6f}",
                f"k_i={k_i:.6f}",
                f"applicability={applicability}",
                f"corroboration_coefficient={corroboration:.6f}",
                f"C_i^s=clamp(c_i*k_i*corroboration)={static:.6f}",
                f"lambda={self.config.llm_trust:.6f}",
                f"formula={formula}",
                f"C_i={final:.6f}",
                f"independent_engine_count={independent_engine_count}",
                f"filtered={str(filtered).lower()}",
            ),
        )

    def calculate_all(
        self,
        findings: tuple[Finding, ...],
        reviews: tuple[LlmReview, ...],
        independent_counts: Mapping[str, int],
    ) -> tuple[FindingConfidence, ...]:
        by_finding = {review.finding_id: review for review in reviews}
        return tuple(
            self.calculate(
                finding,
                by_finding.get(finding.finding_id),
                independent_engine_count=independent_counts.get(finding.finding_id, 1),
            )
            for finding in sorted(findings, key=lambda item: item.finding_id)
        )
