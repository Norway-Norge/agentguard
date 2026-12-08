"""Versioned MCP evidence calibration without an analyzer reliability multiplier."""

from __future__ import annotations

from collections.abc import Mapping

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpScoringConfig
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    FindingConfidence,
    LlmReview,
    LlmVerdict,
)


def evidence_class(finding: Finding) -> str:
    dynamic = finding.dynamic_evidence
    if dynamic is not None:
        if dynamic.oracle_status is not OracleStatus.CONFIRMED:
            return "dynamic_unconfirmed"
        if dynamic.process_diff or dynamic.file_diff or dynamic.network_diff:
            return "dynamic_side_effect"
        return "dynamic_canary"
    if finding.engine is AnalyzerEngine.TAINT and finding.complete_attack_chain:
        return "taint_complete"
    return {
        AnalyzerEngine.AST: "ast",
        AnalyzerEngine.YARA: "yara",
        AnalyzerEngine.PROTOCOL: "protocol",
        AnalyzerEngine.REGEX: "regex",
        AnalyzerEngine.LLM: "llm",
        AnalyzerEngine.SEMANTIC: "ast",
        AnalyzerEngine.DEPENDENCY: "protocol",
        AnalyzerEngine.TAINT: "protocol",
        AnalyzerEngine.DYNAMIC: "dynamic_unconfirmed",
    }[finding.engine]


def context_class(finding: Finding) -> str:
    if (
        finding.dynamic_evidence is not None
        and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
    ):
        return "dynamic_triggered"
    if (
        finding.target_type is TargetType.MCP_REMOTE
        and finding.reachable is ReachabilityStatus.REACHABLE
    ):
        return "remote_direct"
    if finding.reachable is ReachabilityStatus.REACHABLE:
        return "source_reachable"
    if finding.reachable is ReachabilityStatus.UNREACHABLE:
        return "unreachable"
    return "unknown"


class McpConfidenceCalculator:
    def __init__(self, config: McpScoringConfig) -> None:
        self.config = config

    def calculate(
        self,
        finding: Finding,
        review: LlmReview | None = None,
        *,
        independent_engine_count: int = 1,
    ) -> FindingConfidence:
        evidence_key = evidence_class(finding)
        context_key = context_class(finding)
        c_i = self.config.evidence_confidences[evidence_key]
        k_i = self.config.context_coefficients[context_key]
        static = min(1.0, max(0.0, c_i * k_i))
        verdict = review.verdict if review else LlmVerdict.UNAVAILABLE
        probability = review.probability if review else 0.0
        dynamic_confirmed = evidence_key in {"dynamic_side_effect", "dynamic_canary"}
        strongly_proven = finding.complete_attack_chain or finding.severity in {
            Severity.HIGH,
            Severity.CRITICAL,
        }
        if dynamic_confirmed:
            final = static
            formula = "C_i=C_i^s (dynamic Oracle evidence is immutable to LLM review)"
        elif verdict is LlmVerdict.CONFIRMED:
            increase_cap = 0.10 if strongly_proven else 0.15
            final = min(1.0, static + increase_cap * probability)
            formula = f"min(1,C_i^s+{increase_cap:.2f}*p_i)"
        elif verdict is LlmVerdict.DENIED:
            reduction_cap = 0.10 if strongly_proven else 0.20
            final = max(0.0, static - reduction_cap * probability)
            formula = f"max(0,C_i^s-{reduction_cap:.2f}*q_i)"
        else:
            final = static
            formula = "C_i=C_i^s"
        filtered = False
        return FindingConfidence(
            finding_id=finding.finding_id,
            c_i=c_i,
            k_i=k_i,
            static_confidence=static,
            llm_verdict=verdict,
            llm_probability=probability,
            final_confidence=final,
            filtered=filtered,
            calculation_trace=(
                f"evidence_class={evidence_key}",
                f"context_class={context_key}",
                f"c_i={c_i:.6f}",
                f"k_i={k_i:.6f}",
                f"C_i^s=clamp(c_i*k_i)={static:.6f}",
                f"formula={formula}",
                f"C_i={final:.6f}",
                f"independent_engine_count={independent_engine_count}",
                f"filtered={str(filtered).lower()}",
                "analyzer_reliability_multiplier=not_used",
                "dynamic Oracle evidence is not recalibrated by LLM",
                "complete chains and HIGH/CRITICAL permit at most 0.10 absolute LLM delta",
                "all Formal findings remain active under LLM denial",
            ),
        )

    def calculate_all(
        self,
        findings: tuple[Finding, ...],
        reviews: tuple[LlmReview, ...] = (),
        independent_counts: Mapping[str, int] | None = None,
    ) -> tuple[FindingConfidence, ...]:
        review_by_id = {item.finding_id: item for item in reviews}
        counts = independent_counts or {}
        return tuple(
            self.calculate(
                finding,
                review_by_id.get(finding.finding_id),
                independent_engine_count=counts.get(finding.finding_id, 1),
            )
            for finding in sorted(findings, key=lambda item: item.finding_id)
        )
