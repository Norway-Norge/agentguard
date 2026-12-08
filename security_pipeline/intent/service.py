"""Deterministic intent projection from normalized evidence and scoped uncertainty."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity
from agentshield.agentguard.security_pipeline.common.contracts import (
    AnalysisCoverage,
    IntentAssessment,
    UncertaintyAssessment,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisOutcomeStatus,
    IntentDisposition,
    IntentLabel,
    UncertaintyImpact,
)
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


@dataclass(frozen=True)
class IntentProjectionPolicy:
    policy_version: str
    decisive_root_cause_markers: tuple[str, ...]
    contextual_root_cause_markers: tuple[str, ...]
    suspicious_root_cause_markers: tuple[str, ...]
    decision_scope_markers: tuple[str, ...]
    executable_suffixes: frozenset[str]
    decisive_composites: tuple[tuple[str, str], ...]
    offline_decisive_rule_ids: frozenset[str]


def _string_tuple(payload: dict[str, Any], key: str) -> tuple[str, ...]:
    value = payload.get(key)
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        raise ValueError(f"intent projection policy requires a non-empty {key} list")
    return tuple(item.casefold() for item in value)


def load_intent_projection_policy(rules_root: Path | None = None) -> IntentProjectionPolicy:
    root = (rules_root or BUILTIN_RULE_ROOT).resolve()
    resource = (root / "common" / "intent-projection.yaml").resolve()
    if root not in resource.parents or not resource.is_file():
        raise ValueError("intent projection policy is unavailable")
    payload = yaml.safe_load(resource.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("intent projection policy must be a mapping")
    raw_composites = payload.get("decisive_composites")
    if not isinstance(raw_composites, list) or not raw_composites:
        raise ValueError("intent projection policy requires decisive composites")
    composites: list[tuple[str, str]] = []
    for item in raw_composites:
        if not isinstance(item, list) or len(item) != 2 or not all(
            isinstance(marker, str) and marker for marker in item
        ):
            raise ValueError("each decisive composite requires exactly two markers")
        composites.append((item[0].casefold(), item[1].casefold()))
    return IntentProjectionPolicy(
        policy_version=str(payload.get("policy_version") or ""),
        decisive_root_cause_markers=_string_tuple(payload, "decisive_root_cause_markers"),
        contextual_root_cause_markers=_string_tuple(
            payload, "contextual_root_cause_markers"
        ),
        suspicious_root_cause_markers=_string_tuple(
            payload, "suspicious_root_cause_markers"
        ),
        decision_scope_markers=_string_tuple(payload, "decision_scope_markers"),
        executable_suffixes=frozenset(_string_tuple(payload, "executable_suffixes")),
        decisive_composites=tuple(composites),
        offline_decisive_rule_ids=frozenset(
            item.upper() for item in _string_tuple(payload, "offline_decisive_rule_ids")
        ),
    )


def _is_executable_location(finding: Finding, policy: IntentProjectionPolicy) -> bool:
    path = (
        finding.location.relative_path
        if finding.location and finding.location.relative_path
        else ""
    )
    return Path(path).suffix.casefold() in policy.executable_suffixes


def _is_decisive(finding: Finding, policy: IntentProjectionPolicy) -> bool:
    if not finding.active or finding.evidence_tier is not EvidenceTier.FORMAL:
        return False
    cause = finding.root_cause.casefold()
    if (
        finding.dynamic_evidence
        and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
    ):
        return True
    if finding.reachable is ReachabilityStatus.UNREACHABLE:
        return False
    if any(marker in cause for marker in policy.decisive_root_cause_markers):
        return True
    contextual = any(marker in cause for marker in policy.contextual_root_cause_markers)
    executable_proof = (
        finding.dynamic_evidence is not None
        or _is_executable_location(finding, policy)
        or (finding.taint_path is not None and finding.complete_attack_chain)
    )
    return bool(
        contextual
        and finding.severity in {Severity.HIGH, Severity.CRITICAL}
        and executable_proof
    )


def _decisive_composite(
    findings: Iterable[Finding], policy: IntentProjectionPolicy
) -> tuple[Finding, ...]:
    """Recognize destructive intent only when independent high-impact actions co-occur."""

    candidates = tuple(
        item
        for item in findings
        if item.active
        and item.evidence_tier is EvidenceTier.FORMAL
        and item.reachable is not ReachabilityStatus.UNREACHABLE
        and item.severity in {Severity.HIGH, Severity.CRITICAL}
    )
    for left, right in policy.decisive_composites:
        left_findings = tuple(
            item for item in candidates if left in item.root_cause.casefold()
        )
        right_findings = tuple(
            item for item in candidates if right in item.root_cause.casefold()
        )
        if left_findings and right_findings:
            combined = {
                item.finding_id: item for item in (*left_findings, *right_findings)
            }
            return tuple(combined[key] for key in sorted(combined))
    return ()


def _is_suspicious_intent_signal(
    finding: Finding, policy: IntentProjectionPolicy
) -> bool:
    if (
        not finding.active
        or finding.evidence_tier is not EvidenceTier.FORMAL
        or finding.severity not in {Severity.HIGH, Severity.CRITICAL}
        or finding.reachable is ReachabilityStatus.UNREACHABLE
    ):
        return False
    cause = finding.root_cause.casefold()
    if any(marker in cause for marker in policy.decisive_root_cause_markers):
        return True
    contextual = (
        *policy.contextual_root_cause_markers,
        *policy.suspicious_root_cause_markers,
    )
    return bool(
        any(marker in cause for marker in contextual)
        and (
            _is_executable_location(finding, policy)
            or finding.auto_triggered
            or finding.taint_path is not None
            or finding.dynamic_evidence is not None
        )
    )


def uncertainty_impact(
    item: UncertaintyAssessment,
    policy: IntentProjectionPolicy | None = None,
) -> UncertaintyImpact:
    effective_policy = policy or load_intent_projection_policy()
    declared = getattr(item, "impact", None)
    if declared is UncertaintyImpact.DECISION_CRITICAL:
        return declared
    scopes = tuple((*item.supported_scope, *item.unsupported_scope))
    if item.analysis_status.value == "FAILED":
        return UncertaintyImpact.DECISION_CRITICAL
    if any(
        marker in scope.casefold()
        for scope in scopes
        for marker in effective_policy.decision_scope_markers
    ):
        return UncertaintyImpact.DECISION_CRITICAL
    if item.execution_proof.value == "STATIC_REACHABLE":
        return UncertaintyImpact.DECISION_CRITICAL
    if isinstance(declared, UncertaintyImpact):
        return declared
    if item.known_node_ids or item.known_edge_ids:
        return UncertaintyImpact.LOCAL
    return UncertaintyImpact.NON_CRITICAL


class IntentAssessmentService:
    """Build one canonical intent result for every public adapter and report."""

    def __init__(self, *, rules_root: Path | None = None) -> None:
        self.policy = load_intent_projection_policy(rules_root)

    def assess(
        self,
        *,
        target_hash: str,
        findings: Iterable[Finding],
        uncertainties: Iterable[UncertaintyAssessment] = (),
        semantic_disposition: IntentDisposition = IntentDisposition.NO_RELEVANT_RISK_DETECTED,
        coverage: AnalysisCoverage | None = None,
        analysis_status: AnalysisOutcomeStatus = AnalysisOutcomeStatus.OK,
    ) -> IntentAssessment:
        materialized_findings = tuple(findings)
        materialized_uncertainties = tuple(uncertainties)
        decisive_by_finding = tuple(
            item for item in materialized_findings if _is_decisive(item, self.policy)
        )
        decisive_index = {
            item.finding_id: item
            for item in (
                *decisive_by_finding,
                *_decisive_composite(materialized_findings, self.policy),
            )
        }
        decisive = tuple(decisive_index[key] for key in sorted(decisive_index))
        critical = tuple(
            item
            for item in materialized_uncertainties
            if uncertainty_impact(item, self.policy) is UncertaintyImpact.DECISION_CRITICAL
        )
        effective_status = analysis_status
        if critical and analysis_status is AnalysisOutcomeStatus.OK:
            effective_status = AnalysisOutcomeStatus.PARTIAL
        suspicious = tuple(
            item
            for item in materialized_findings
            if _is_suspicious_intent_signal(item, self.policy)
        )
        effective_coverage = coverage or AnalysisCoverage(
            overall=1.0 if analysis_status is AnalysisOutcomeStatus.OK else 0.0,
            production_entry=1.0 if analysis_status is AnalysisOutcomeStatus.OK else 0.0,
            automatic_entry=1.0 if analysis_status is AnalysisOutcomeStatus.OK else 0.0,
            documentation=1.0 if analysis_status is AnalysisOutcomeStatus.OK else 0.0,
            supported_units=0,
            total_units=0,
            decision_critical_unresolved_count=len(critical),
        )
        if decisive or semantic_disposition is IntentDisposition.CONFIRMED_RISK:
            disposition = IntentDisposition.CONFIRMED_RISK
            label = IntentLabel.MALICIOUS
            confidence = max(
                (item.calibrated_confidence for item in decisive),
                default=0.90,
            )
            reasons = ("DECISIVE_MALICIOUS_EVIDENCE",)
            supporting = tuple(sorted(item.finding_id for item in decisive))
        elif suspicious:
            disposition = IntentDisposition.SUSPICIOUS
            label = IntentLabel.UNKNOWN
            confidence = max(
                (item.calibrated_confidence for item in suspicious),
                default=0.62,
            )
            reasons = ("SUSPICIOUS_BUT_INCOMPLETE_EVIDENCE",)
            supporting = tuple(sorted(item.finding_id for item in suspicious))
        elif critical or effective_status is not AnalysisOutcomeStatus.OK:
            disposition = IntentDisposition.UNKNOWN
            label = IntentLabel.UNKNOWN
            confidence = max((item.confidence for item in critical), default=0.50)
            reasons = ("DECISION_CRITICAL_ANALYSIS_GAP",)
            supporting = ()
        else:
            disposition = IntentDisposition.NO_RELEVANT_RISK_DETECTED
            label = IntentLabel.BENIGN
            confidence = effective_coverage.overall
            reasons = ("NO_RELEVANT_RISK_WITHIN_ANALYZED_SCOPE",)
            supporting = ()
        return IntentAssessment(
            target_hash=target_hash,
            label=label,
            evidence_confidence=confidence,
            disposition=disposition,
            reason_codes=reasons,
            supporting_finding_ids=supporting,
            analysis_coverage=effective_coverage.model_copy(
                update={"decision_critical_unresolved_count": len(critical)}
            ),
            decision_critical_uncertainties=tuple(
                sorted(item.assessment_id for item in critical)
            ),
            analysis_status=effective_status,
        )
