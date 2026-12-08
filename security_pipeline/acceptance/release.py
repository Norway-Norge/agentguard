"""M10 release, limitation, blocking, and rollback decisions."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.acceptance.models import (
    AcceptanceRisk,
    MetricAcceptance,
    MetricId,
    ReleaseDecision,
    ReleaseOutcome,
    RiskAction,
)
from agentshield.agentguard.security_pipeline.governance.models import ReleaseStage, RuleReleaseReport


def decide_release(
    *,
    all_acceptance_passed: bool,
    metrics: tuple[MetricAcceptance, ...],
    risks: tuple[AcceptanceRisk, ...],
    rule_release: RuleReleaseReport,
) -> ReleaseDecision:
    """Derive one release result without allowing callers to override safety gates."""
    by_metric = {item.metric: item for item in metrics}
    hard_block = by_metric[MetricId.HARD_BLOCK_RECALL]
    high_privilege = by_metric[MetricId.HIGH_PRIVILEGE_FALSE_BLOCK_RATE]
    hard_block_missed = hard_block.numerator != hard_block.denominator
    critical_failure = hard_block_missed or not high_privilege.passed
    previous = rule_release.previous_stable_version

    if rule_release.stage is ReleaseStage.ROLLED_BACK:
        if previous is None:
            raise ValueError("rolled-back releases require the retained stable version")
        return ReleaseDecision(
            outcome=ReleaseOutcome.ROLLBACK,
            allowed=False,
            reasons=("rule governance already rolled the candidate back",),
            rollback_version=previous,
        )

    if critical_failure:
        reasons = []
        if hard_block_missed:
            reasons.append("at least one malicious Hard Block sample was missed")
        if not high_privilege.passed:
            reasons.append("normal high-privilege false blocking exceeded 1%")
        if previous is not None:
            return ReleaseDecision(
                outcome=ReleaseOutcome.ROLLBACK,
                allowed=False,
                reasons=tuple(reasons),
                rollback_version=previous,
            )
        return ReleaseDecision(
            outcome=ReleaseOutcome.BLOCKED,
            allowed=False,
            reasons=tuple(reasons),
        )

    unresolved_blocking = tuple(item for item in risks if item.blocking and not item.resolved)
    if (
        all_acceptance_passed
        and not unresolved_blocking
        and rule_release.stage is ReleaseStage.PRODUCTION
        and rule_release.release_allowed
    ):
        return ReleaseDecision(
            outcome=ReleaseOutcome.FORMAL_RELEASE,
            allowed=True,
            reasons=("all module, MVP, security, integration and quantitative gates passed",),
        )

    restrictions = [
        item.description
        for item in risks
        if item.resolved and item.action in {RiskAction.SHADOW, RiskAction.RESTRICT}
    ]
    if rule_release.stage is ReleaseStage.SHADOW:
        restrictions.append("rules remain shadow-only and cannot block")
    elif rule_release.stage is ReleaseStage.CANARY:
        restrictions.append("rules remain limited to the canary population")

    if restrictions and not unresolved_blocking:
        return ReleaseDecision(
            outcome=ReleaseOutcome.LIMITED_RELEASE,
            allowed=True,
            reasons=("formal release gates are incomplete; explicit limitations apply",),
            restrictions=tuple(dict.fromkeys(restrictions)),
        )
    return ReleaseDecision(
        outcome=ReleaseOutcome.BLOCKED,
        allowed=False,
        reasons=("one or more mandatory acceptance or release-governance gates failed",),
    )
