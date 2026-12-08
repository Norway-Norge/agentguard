from __future__ import annotations

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.acceptance import MetricId, ReleaseOutcome
from agentshield.agentguard.security_pipeline.acceptance.models import MetricAcceptance
from agentshield.agentguard.security_pipeline.acceptance.performance import assemble_metrics
from agentshield.agentguard.security_pipeline.acceptance.release import decide_release
from agentshield.agentguard.security_pipeline.governance.models import MetricResult, ReleaseMetrics, ReleaseStage
from agentshield.agentguard.tests.plans_v2.m08_helpers import passing_metrics
from agentshield.agentguard.tests.plans_v2.m10_helpers import passing_acceptance, release_report


def _metric_evidence() -> dict[MetricId, tuple[str, ...]]:
    return {item: (f"evidence_metric_{item.value}",) for item in MetricId}


def test_m08_metrics_are_reused_and_dynamic_budget_is_the_twelfth_gate() -> None:
    results = assemble_metrics(
        passing_metrics(),
        max_dynamic_calls=10,
        evidence_by_metric=_metric_evidence(),
    )
    by_name = {item.metric: item for item in results}
    assert len(by_name) == 12
    assert all(item.passed for item in results)
    assert by_name[MetricId.DYNAMIC_TOOL_CALL_BUDGET].value == 10


def test_dynamic_budget_above_ten_fails() -> None:
    result = assemble_metrics(
        passing_metrics(),
        max_dynamic_calls=11,
        evidence_by_metric=_metric_evidence(),
    )
    budget = next(item for item in result if item.metric is MetricId.DYNAMIC_TOOL_CALL_BUDGET)
    assert not budget.passed


def test_missing_metric_or_automated_evidence_cannot_be_silently_accepted() -> None:
    incomplete = ReleaseMetrics(
        results=passing_metrics().results[:-1],
        performance=passing_metrics().performance,
        correctness_observation_count=1,
    )
    with pytest.raises(ValueError, match="metrics mismatch"):
        assemble_metrics(
            incomplete,
            max_dynamic_calls=10,
            evidence_by_metric=_metric_evidence(),
        )
    evidence = _metric_evidence()
    evidence.pop(MetricId.REPORT_REPRODUCIBILITY)
    with pytest.raises(ValueError, match="twelve metrics"):
        assemble_metrics(
            passing_metrics(),
            max_dynamic_calls=10,
            evidence_by_metric=evidence,
        )


def test_duplicate_metric_cannot_be_silently_collapsed() -> None:
    metrics = passing_metrics()
    duplicated = metrics.model_copy(update={"results": (*metrics.results, metrics.results[0])})
    with pytest.raises(ValueError, match="duplicate"):
        assemble_metrics(
            duplicated,
            max_dynamic_calls=10,
            evidence_by_metric=_metric_evidence(),
        )


def test_metric_passed_flag_cannot_override_threshold() -> None:
    with pytest.raises(ValidationError, match="derived"):
        MetricAcceptance(
            metric=MetricId.HARD_BLOCK_RECALL,
            value=0.5,
            threshold=0.99,
            comparator="gte",
            passed=True,
            numerator=1,
            denominator=2,
            evidence_ids=("evidence_metric_hard_block_recall",),
        )


def test_all_passing_production_evidence_allows_formal_release() -> None:
    report = passing_acceptance()
    assert report.decision.outcome is ReleaseOutcome.FORMAL_RELEASE
    assert report.decision.allowed
    assert all(item.passed for item in report.metrics)
    assert all(item.passed for item in report.milestones)


def test_shadow_evidence_is_limited_and_cannot_formally_release() -> None:
    report = passing_acceptance(stage=ReleaseStage.SHADOW)
    assert report.decision.outcome is ReleaseOutcome.LIMITED_RELEASE
    assert report.decision.allowed
    assert "shadow-only" in " ".join(report.decision.restrictions)


def test_any_hard_block_miss_forbids_release_even_when_recall_is_99_percent() -> None:
    metrics = passing_metrics()
    altered_results = tuple(
        MetricResult(
            metric=item.metric,
            value=0.99,
            threshold=item.threshold,
            comparator=item.comparator,
            passed=True,
            numerator=99,
            denominator=100,
        )
        if item.metric == "hard_block_recall"
        else item
        for item in metrics.results
    )
    altered_metrics = metrics.model_copy(update={"results": altered_results})
    rule_release = release_report().model_copy(
        update={
            "metrics": altered_metrics,
            "previous_stable_version": "1.0.0",
        }
    )
    accepted = assemble_metrics(
        altered_metrics,
        max_dynamic_calls=10,
        evidence_by_metric=_metric_evidence(),
    )
    decision = decide_release(
        all_acceptance_passed=True,
        metrics=accepted,
        risks=(),
        rule_release=rule_release,
    )
    assert decision.outcome is ReleaseOutcome.ROLLBACK
    assert decision.rollback_version == "1.0.0"
    acceptance = passing_acceptance(rule_release_override=rule_release)
    assert acceptance.decision.outcome is ReleaseOutcome.ROLLBACK
    assert not acceptance.decision.allowed


def test_high_privilege_false_block_above_one_percent_blocks() -> None:
    metrics = list(
        assemble_metrics(
            passing_metrics(),
            max_dynamic_calls=10,
            evidence_by_metric=_metric_evidence(),
        )
    )
    index = next(
        index
        for index, item in enumerate(metrics)
        if item.metric is MetricId.HIGH_PRIVILEGE_FALSE_BLOCK_RATE
    )
    metrics[index] = MetricAcceptance(
        metric=MetricId.HIGH_PRIVILEGE_FALSE_BLOCK_RATE,
        value=0.02,
        threshold=0.01,
        comparator="lte",
        passed=False,
        numerator=2,
        denominator=100,
        evidence_ids=("evidence_metric_high_privilege_false_block_rate",),
    )
    decision = decide_release(
        all_acceptance_passed=False,
        metrics=tuple(metrics),
        risks=(),
        rule_release=release_report(),
    )
    assert decision.outcome is ReleaseOutcome.BLOCKED
    assert not decision.allowed
