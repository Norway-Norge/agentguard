"""Shadow, canary, production, signed rollback, and release reporting."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime

from packaging.version import Version

from agentshield.agentguard.security_pipeline.governance.models import (
    HoldoutReceipt,
    HoldoutReleaseDecision,
    ReleaseAudit,
    ReleaseCandidate,
    ReleaseStage,
    RuleBundle,
    RuleReleaseReport,
)
from agentshield.agentguard.security_pipeline.governance.registry import RuleRegistry

_NEXT_STAGE = {
    ReleaseStage.DRAFT: ReleaseStage.SHADOW,
    ReleaseStage.SHADOW: ReleaseStage.CANARY,
    ReleaseStage.CANARY: ReleaseStage.PRODUCTION,
}
_HISTORY = {
    ReleaseStage.DRAFT: (),
    ReleaseStage.SHADOW: ((ReleaseStage.DRAFT, ReleaseStage.SHADOW),),
    ReleaseStage.CANARY: (
        (ReleaseStage.DRAFT, ReleaseStage.SHADOW),
        (ReleaseStage.SHADOW, ReleaseStage.CANARY),
    ),
    ReleaseStage.PRODUCTION: (
        (ReleaseStage.DRAFT, ReleaseStage.SHADOW),
        (ReleaseStage.SHADOW, ReleaseStage.CANARY),
        (ReleaseStage.CANARY, ReleaseStage.PRODUCTION),
    ),
}


def _result_digest(candidate: ReleaseCandidate) -> str:
    payload = {
        "bundle": candidate.bundle.manifest.content_digest,
        "corpus": candidate.bundle.manifest.version_lock.corpus_version,
        "metrics": [item.model_dump(mode="json") for item in candidate.metrics.results],
        "replay": candidate.replay.model_dump(mode="json"),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()


class ReleaseGovernance:
    """Enforce ordered promotion and retain reproducible stable bundles."""

    def __init__(self, registry: RuleRegistry) -> None:
        self.registry = registry
        self._stable: dict[str, tuple[RuleBundle, str]] = {}

    @staticmethod
    def validate_rule_changes(previous: RuleBundle, current: RuleBundle) -> None:
        """Require every changed retained rule to carry a newer semantic version."""

        old_rules = {rule.rule_id: rule for rule in previous.rules}
        for rule in current.rules:
            old = old_rules.get(rule.rule_id)
            if old is None:
                continue
            old_payload = old.model_dump(mode="json", exclude={"version"})
            new_payload = rule.model_dump(mode="json", exclude={"version"})
            if old_payload != new_payload and Version(rule.version) <= Version(old.version):
                raise ValueError(f"changed rule {rule.rule_id} requires a newer version")

    def promote(
        self,
        candidate: ReleaseCandidate,
        *,
        target: ReleaseStage,
        actor: str,
        reason: str,
        recorded_at: datetime,
    ) -> ReleaseCandidate:
        history = tuple((item.from_stage, item.to_stage) for item in candidate.audits)
        if history != _HISTORY.get(candidate.stage):
            raise ValueError("release audit history does not prove every required stage")
        if not self.registry.verify(candidate.bundle):
            raise ValueError("rule bundle signature is invalid")
        if _NEXT_STAGE.get(candidate.stage) is not target:
            raise ValueError("release stages must progress draft -> shadow -> canary -> production")
        if not (
            candidate.validation.compiled
            and candidate.validation.unit_tests_passed
            and candidate.validation.regression_tests_passed
        ):
            raise ValueError("compile, unit, and regression checks must pass before promotion")
        if target in {ReleaseStage.CANARY, ReleaseStage.PRODUCTION} and not (
            candidate.metrics.passed
        ):
            raise ValueError("acceptance metrics block canary and production promotion")
        audit = ReleaseAudit(
            from_stage=candidate.stage,
            to_stage=target,
            actor=actor,
            reason=reason,
            recorded_at=recorded_at,
        )
        return candidate.model_copy(update={"stage": target, "audits": (*candidate.audits, audit)})

    def report(self, candidate: ReleaseCandidate, *, created_at: datetime) -> RuleReleaseReport:
        history = tuple((item.from_stage, item.to_stage) for item in candidate.audits)
        if candidate.stage in _HISTORY and history != _HISTORY[candidate.stage]:
            raise ValueError("release report requires a complete ordered audit history")
        if not self.registry.verify(candidate.bundle):
            raise ValueError("release report requires a valid rule bundle signature")
        digest = _result_digest(candidate)
        report = RuleReleaseReport(
            release_id=(
                f"{candidate.bundle.manifest.bundle_id}:"
                f"{candidate.bundle.manifest.version_lock.bundle_version}"
            ),
            bundle_manifest=candidate.bundle.manifest,
            stage=candidate.stage,
            previous_stable_version=candidate.previous_stable_version,
            change_reason=candidate.change_reason,
            compatibility_strategy=candidate.compatibility_strategy,
            validation=candidate.validation,
            metrics=candidate.metrics,
            replay=candidate.replay,
            audits=candidate.audits,
            release_allowed=(
                candidate.stage is ReleaseStage.PRODUCTION
                and candidate.validation.compiled
                and candidate.validation.unit_tests_passed
                and candidate.validation.regression_tests_passed
                and candidate.metrics.passed
            ),
            result_digest=digest,
            created_at=created_at,
        )
        if report.release_allowed:
            version = candidate.bundle.manifest.version_lock.bundle_version
            self._stable[version] = (candidate.bundle, digest)
        return report

    def rollback(
        self,
        candidate: ReleaseCandidate,
        *,
        stable_version: str,
        replayed_result_digest: str,
        actor: str,
        reason: str,
        recorded_at: datetime,
    ) -> ReleaseCandidate:
        stable = self._stable.get(stable_version)
        if stable is None:
            raise ValueError("rollback target is not a retained stable bundle")
        bundle, expected_digest = stable
        if not self.registry.verify(bundle):
            raise ValueError("rollback bundle signature is invalid")
        if replayed_result_digest != expected_digest:
            raise ValueError("rollback result is not reproducible for the locked old version")
        audit = ReleaseAudit(
            from_stage=candidate.stage,
            to_stage=ReleaseStage.ROLLED_BACK,
            actor=actor,
            reason=reason,
            recorded_at=recorded_at,
        )
        return candidate.model_copy(
            update={
                "bundle": bundle,
                "stage": ReleaseStage.ROLLED_BACK,
                "audits": (*candidate.audits, audit),
                "expected_rollback_digest": expected_digest,
            }
        )


class HoldoutReleaseGate:
    """Require an aggregate receipt from the configured independent holdout issuer."""

    def __init__(self, trusted_issuer: str) -> None:
        if not trusted_issuer:
            raise ValueError("a trusted independent Holdout issuer is required")
        self.trusted_issuer = trusted_issuer

    def evaluate(
        self,
        *,
        mandatory_checks_passed: bool,
        rollback_verified: bool,
        receipt: HoldoutReceipt | None,
    ) -> HoldoutReleaseDecision:
        reasons: list[str] = []
        if not mandatory_checks_passed:
            reasons.append("mandatory project checks failed")
        if not rollback_verified:
            reasons.append("schema/rule rollback was not verified")
        if receipt is None:
            reasons.append("independent Release Holdout receipt is missing")
        elif receipt.issuer != self.trusted_issuer:
            reasons.append("Release Holdout issuer is not trusted")
        elif receipt.failed or receipt.invariant_failures:
            reasons.append("Release Holdout contains failed cases or invariants")
        return HoldoutReleaseDecision(
            allowed=not reasons,
            reasons=tuple(reasons or ("all mandatory release checks passed",)),
            holdout_suite_hash=receipt.suite_hash if receipt else None,
        )
