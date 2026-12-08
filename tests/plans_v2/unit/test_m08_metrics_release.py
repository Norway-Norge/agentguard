from __future__ import annotations

from datetime import timedelta

import pytest

from agentshield.agentguard.security_pipeline.governance.metrics import AcceptanceMetricGate
from agentshield.agentguard.security_pipeline.governance.models import (
    MetricObservation,
    PerformanceObservation,
    ReleaseStage,
    ReproducibilityObservation,
)
from agentshield.agentguard.security_pipeline.governance.release import ReleaseGovernance
from agentshield.agentguard.tests.plans_v2.m08_helpers import NOW, candidate, passing_metrics, registry


def _by_name(metrics):
    return {result.metric: result for result in metrics.results}


def test_all_acceptance_metrics_are_calculated_from_observations() -> None:
    metrics = passing_metrics()
    values = _by_name(metrics)
    assert len(values) == 11
    assert metrics.passed
    assert values["deterministic_static_precision"].value == 1.0
    assert values["complete_taint_precision"].value == 1.0
    assert values["sanitizer_wrong_clean_rate"].value == 0.0
    assert values["unknown_safe_misclassification_rate"].value == 0.0
    assert values["hard_block_recall"].value == 1.0
    assert values["high_privilege_false_block_rate"].value == 0.0
    assert values["dynamic_mcp_false_positive_rate"].value == 0.0
    assert values["mcp_enumeration_completeness"].value == 1.0
    assert values["medium_repository_seconds"].value == 30.0
    assert values["report_reproducibility"].value == 1.0
    assert values["calculation_trace_completeness"].value == 1.0


def test_threshold_boundaries_match_the_plan() -> None:
    observations: list[MetricObservation] = []
    observations.extend(
        MetricObservation(
            case_id=f"static-{index}",
            metric="deterministic_static",
            expected_positive=index < 90,
            observed_positive=True,
        )
        for index in range(100)
    )
    observations.extend(
        MetricObservation(
            case_id=f"taint-{index}",
            metric="complete_taint",
            expected_positive=index < 95,
            observed_positive=True,
        )
        for index in range(100)
    )
    for metric in ("sanitizer_wrong_clean", "unknown_safe"):
        observations.append(
            MetricObservation(
                case_id=metric,
                metric=metric,
                expected_positive=False,
                observed_positive=False,
            )
        )
    observations.extend(
        MetricObservation(
            case_id=f"hb-{index}",
            metric="hard_block",
            expected_positive=True,
            observed_positive=index < 99,
        )
        for index in range(100)
    )
    observations.extend(
        MetricObservation(
            case_id=f"priv-{index}",
            metric="high_privilege_block",
            expected_positive=False,
            observed_positive=index == 0,
        )
        for index in range(100)
    )
    observations.extend(
        MetricObservation(
            case_id=f"dynamic-{index}",
            metric="dynamic_mcp",
            expected_positive=False,
            observed_positive=index < 3,
        )
        for index in range(100)
    )
    observations.append(
        MetricObservation(
            case_id="enum",
            metric="mcp_enumeration",
            expected_positive=True,
            observed_positive=True,
        )
    )
    metrics = AcceptanceMetricGate.calculate(
        observations=tuple(observations),
        performance=(
            PerformanceObservation(
                case_id="performance",
                duration_seconds=60.0,
                completed=True,
            ),
        ),
        reproducibility=(
            ReproducibilityObservation(
                case_id="replay",
                first_digest="a" * 64,
                replay_digest="a" * 64,
                calculation_trace_complete=True,
            ),
        ),
    )
    assert metrics.passed


def test_incomplete_performance_observation_cannot_pass() -> None:
    base = passing_metrics()
    observations = (
        MetricObservation(
            case_id="static",
            metric="deterministic_static",
            expected_positive=True,
            observed_positive=True,
        ),
    )
    metrics = AcceptanceMetricGate.calculate(
        observations=observations,
        performance=(
            *base.performance,
            PerformanceObservation(
                case_id="unfinished",
                duration_seconds=1.0,
                completed=False,
            ),
        ),
        reproducibility=(
            ReproducibilityObservation(
                case_id="replay",
                first_digest="a" * 64,
                replay_digest="a" * 64,
                calculation_trace_complete=True,
            ),
        ),
    )
    assert not _by_name(metrics)["medium_repository_seconds"].passed


@pytest.mark.parametrize(
    ("metric", "expected_positive", "observed_positive"),
    [
        ("hard_block", True, False),
        ("high_privilege_block", False, True),
        ("dynamic_mcp", False, True),
        ("mcp_enumeration", True, False),
    ],
)
def test_critical_metric_failures_block_release(
    metric: str,
    expected_positive: bool,
    observed_positive: bool,
) -> None:
    base = candidate()
    observations = (
        MetricObservation(
            case_id="failure",
            metric=metric,
            expected_positive=expected_positive,
            observed_positive=observed_positive,
        ),
    )
    failed_metrics = AcceptanceMetricGate.calculate(
        observations=observations,
        performance=(
            PerformanceObservation(case_id="perf", duration_seconds=10.0, completed=True),
        ),
        reproducibility=(
            ReproducibilityObservation(
                case_id="replay",
                first_digest="a" * 64,
                replay_digest="a" * 64,
                calculation_trace_complete=True,
            ),
        ),
    )
    failed = base.model_copy(update={"metrics": failed_metrics})
    governance = ReleaseGovernance(registry())
    shadow = governance.promote(
        failed,
        target=ReleaseStage.SHADOW,
        actor="ci",
        reason="shadow",
        recorded_at=NOW,
    )
    with pytest.raises(ValueError, match="metrics"):
        governance.promote(
            shadow,
            target=ReleaseStage.CANARY,
            actor="ci",
            reason="canary",
            recorded_at=NOW,
        )


def test_release_cannot_skip_shadow_or_canary() -> None:
    governance = ReleaseGovernance(registry())
    with pytest.raises(ValueError, match="draft -> shadow"):
        governance.promote(
            candidate(),
            target=ReleaseStage.PRODUCTION,
            actor="ci",
            reason="skip",
            recorded_at=NOW,
        )


def test_forged_stage_history_and_tampered_bundle_cannot_promote() -> None:
    governance = ReleaseGovernance(registry())
    forged = candidate().model_copy(update={"stage": ReleaseStage.CANARY})
    with pytest.raises(ValueError, match="audit history"):
        governance.promote(
            forged,
            target=ReleaseStage.PRODUCTION,
            actor="ci",
            reason="forged",
            recorded_at=NOW,
        )
    original = candidate()
    changed_rule = original.bundle.rules[0].model_copy(update={"c_i": 0.1})
    tampered_bundle = original.bundle.model_copy(
        update={"rules": (changed_rule, *original.bundle.rules[1:])}
    )
    tampered = original.model_copy(update={"bundle": tampered_bundle})
    with pytest.raises(ValueError, match="signature"):
        governance.promote(
            tampered,
            target=ReleaseStage.SHADOW,
            actor="ci",
            reason="tampered",
            recorded_at=NOW,
        )


def test_changed_rule_content_requires_a_newer_version() -> None:
    loaded = candidate().bundle
    changed = loaded.rules[0].model_copy(update={"remediation": ("new control",)})
    same_version = loaded.model_copy(update={"rules": (changed, *loaded.rules[1:])})
    with pytest.raises(ValueError, match="newer version"):
        ReleaseGovernance.validate_rule_changes(loaded, same_version)
    upgraded = changed.model_copy(update={"version": "1.1.1"})
    ReleaseGovernance.validate_rule_changes(
        loaded,
        loaded.model_copy(update={"rules": (upgraded, *loaded.rules[1:])}),
    )


def test_ordered_release_report_contains_locked_versions_and_actual_metrics() -> None:
    governance = ReleaseGovernance(registry())
    current = candidate()
    for stage in (ReleaseStage.SHADOW, ReleaseStage.CANARY, ReleaseStage.PRODUCTION):
        current = governance.promote(
            current,
            target=stage,
            actor="ci",
            reason=f"promote to {stage.value}",
            recorded_at=NOW,
        )
    report = governance.report(current, created_at=NOW)
    assert report.release_allowed
    assert report.stage is ReleaseStage.PRODUCTION
    assert report.bundle_manifest.version_lock.bundle_version == "1.1.0"
    assert report.bundle_manifest.version_lock.scoring_versions == {
        "mcp_v1": "1.1.0",
        "skill_v2": "1.1.0",
    }
    assert report.bundle_manifest.version_lock.corpus_version == "1.1.0"
    assert len(report.audits) == 3
    assert report.metrics.performance


def test_rollback_requires_retained_signature_and_reproducible_old_result() -> None:
    governance = ReleaseGovernance(registry())
    stable = candidate()
    for stage in (ReleaseStage.SHADOW, ReleaseStage.CANARY, ReleaseStage.PRODUCTION):
        stable = governance.promote(
            stable,
            target=stage,
            actor="ci",
            reason=stage.value,
            recorded_at=NOW,
        )
    report = governance.report(stable, created_at=NOW)
    newer = candidate().model_copy(
        update={"previous_stable_version": "1.1.0", "stage": ReleaseStage.CANARY}
    )
    with pytest.raises(ValueError, match="not reproducible"):
        governance.rollback(
            newer,
            stable_version="1.1.0",
            replayed_result_digest="0" * 64,
            actor="release-manager",
            reason="bad replay",
            recorded_at=NOW + timedelta(minutes=1),
        )
    rolled_back = governance.rollback(
        newer,
        stable_version="1.1.0",
        replayed_result_digest=report.result_digest,
        actor="release-manager",
        reason="restore stable",
        recorded_at=NOW + timedelta(minutes=2),
    )
    assert rolled_back.stage is ReleaseStage.ROLLED_BACK
    assert rolled_back.expected_rollback_digest == report.result_digest
    assert rolled_back.audits[-1].to_stage is ReleaseStage.ROLLED_BACK
