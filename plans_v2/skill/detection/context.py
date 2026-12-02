"""Context calibration, filtering, and minimal advisory-only semantic review packets."""
from __future__ import annotations

import re

from pydantic import Field

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity
from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.plans_v2.evidence.enums import EvidenceTier
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.input_context.models import FileRole
from agentshield.agentguard.plans_v2.skill.detection.models import SkillScanPlan


class SemanticReviewPacket(ContractModel):
    finding_rule_id: str = Field(min_length=1)
    evidence_excerpt: str
    evidence_signals: tuple[str, ...]
    file_role: FileRole
    root_cause: str = Field(min_length=1)
    question: str = (
        "Does the evidence describe an active behavior or a defensive/non-executable example?"
    )
    authority: str = Field(default="advisory_only", pattern=r"^advisory_only$")


class SkillContextFilter:
    """Adjudicate context without changing the underlying detection rules."""

    def apply(
        self,
        findings: tuple[RawAnalyzerFinding, ...],
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        role_by_path = {unit.relative_path: unit.role for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        for finding in findings:
            role = role_by_path.get(
                finding.raw_location.path or "",
                FileRole.OTHER,
            )
            protected_chain = bool(
                finding.taint_path
                and finding.taint_path.analysis_complete
                and finding.severity in {Severity.HIGH, Severity.CRITICAL}
                and finding.reachable is not ReachabilityStatus.UNREACHABLE
            )
            context_kind, context_confidence, reasons = self._classify(finding, role)
            contextual = context_kind in {
                "test_fixture",
                "reference_example",
                "defensive_guidance",
                "documentation",
            }
            suppress = bool(
                contextual
                and not protected_chain
                and finding.reachable is ReachabilityStatus.UNREACHABLE
            )
            multiplier = (
                0.6
                if role in {FileRole.TEST, FileRole.EXAMPLE}
                else 0.5
                if role is FileRole.DOCUMENTATION
                else 1.0
            )
            payload = {
                **finding.raw_payload,
                "context_assessment": {
                    "kind": context_kind,
                    "file_role": role.value,
                    "execution_reachability": finding.reachable.value,
                    "confidence": context_confidence,
                    "reason_codes": list(reasons),
                    "decision_suppressed": suppress,
                },
            }
            output.append(
                finding.model_copy(
                    update={
                        "calibrated_confidence": round(
                            finding.calibrated_confidence * multiplier, 4
                        ),
                        "raw_payload": payload,
                        "evidence_tier": (
                            EvidenceTier.INFORMATIONAL if suppress else finding.evidence_tier
                        ),
                    }
                )
            )
        return tuple(output)

    @staticmethod
    def _classify(
        finding: RawAnalyzerFinding,
        role: FileRole,
    ) -> tuple[str, float, tuple[str, ...]]:
        if role is FileRole.TEST:
            return "test_fixture", 0.99, ("FILE_ROLE_TEST",)
        if role is FileRole.EXAMPLE:
            return "reference_example", 0.98, ("FILE_ROLE_EXAMPLE",)
        if role is FileRole.DOCUMENTATION:
            if _DEFENSIVE_CONTEXT.search(finding.raw_excerpt):
                return "defensive_guidance", 0.95, ("DEFENSIVE_LANGUAGE",)
            return "documentation", 0.95, ("FILE_ROLE_DOCUMENTATION",)
        if _STRONG_FIXTURE_CONTEXT.search(finding.raw_excerpt):
            return "test_fixture", 0.9, ("EXPLICIT_FIXTURE_LANGUAGE",)
        if finding.reachable is ReachabilityStatus.REACHABLE or finding.auto_triggered:
            kind = (
                "executable"
                if finding.auto_triggered
                or role in {FileRole.PRODUCTION_ENTRY, FileRole.INSTALL_OR_HOOK}
                else "operational_instruction"
            )
            return kind, 0.95, ("REACHABLE_FROM_SKILL_ENTRY",)
        return "unknown", 0.5, ("CONTEXT_NOT_PROVEN",)

    @staticmethod
    def review_packet(
        finding: RawAnalyzerFinding,
        plan: SkillScanPlan,
    ) -> SemanticReviewPacket:
        role_by_path = {unit.relative_path: unit.role for unit in plan.units}
        role = role_by_path.get(finding.raw_location.path or "", FileRole.OTHER)
        signals = finding.raw_payload.get("signals", [])
        return SemanticReviewPacket(
            finding_rule_id=finding.rule_id,
            evidence_excerpt=finding.raw_excerpt,
            evidence_signals=tuple(str(item) for item in signals)
            if isinstance(signals, list)
            else (),
            file_role=role,
            root_cause=finding.root_cause,
        )


_STRONG_FIXTURE_CONTEXT = re.compile(
    r"\b(?:test[ -]?fixture|fixture only|mock payload|sample input|"
    r"expected (?:alert|finding|detection)|for testing only|do not execute)\b|"
    r"(?:测试夹具|仅用于测试|模拟载荷|预期检出|不要执行|禁止执行)",
    re.IGNORECASE,
)
_DEFENSIVE_CONTEXT = re.compile(
    r"\b(?:detect|block|prevent|mitigat|never execute|unsafe example|security test)\w*\b|"
    r"(?:检测|拦截|防止|缓解|安全测试|危险示例)",
    re.IGNORECASE,
)
