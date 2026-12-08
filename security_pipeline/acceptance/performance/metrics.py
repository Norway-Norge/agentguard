"""M10 adapters for the twelve mandatory quantitative acceptance metrics."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Literal

from agentshield.agentguard.security_pipeline.acceptance.models import MetricAcceptance, MetricId
from agentshield.agentguard.security_pipeline.governance.models import ReleaseMetrics

_M08_METRICS = set(MetricId) - {MetricId.DYNAMIC_TOOL_CALL_BUDGET}


def assemble_metrics(
    release_metrics: ReleaseMetrics,
    *,
    max_dynamic_calls: int,
    evidence_by_metric: Mapping[MetricId, tuple[str, ...]],
) -> tuple[MetricAcceptance, ...]:
    """Reuse M08 calculations and add the M10 per-Tool call-budget gate."""
    by_name = {MetricId(item.metric): item for item in release_metrics.results}
    if set(by_name) != _M08_METRICS or len(by_name) != len(release_metrics.results):
        missing = sorted(item.value for item in _M08_METRICS - set(by_name))
        extra = sorted(item.value for item in set(by_name) - _M08_METRICS)
        raise ValueError(
            "release metrics mismatch or duplicate; "
            f"missing={missing}, extra={extra}, count={len(release_metrics.results)}"
        )
    if set(evidence_by_metric) != set(MetricId):
        raise ValueError("all twelve metrics require explicit automated evidence")
    if max_dynamic_calls < 1:
        raise ValueError("dynamic call budget must be positive")

    results = [
        MetricAcceptance(
            metric=metric,
            value=item.value,
            threshold=item.threshold,
            comparator=_comparator(item.comparator),
            passed=item.passed,
            numerator=item.numerator,
            denominator=item.denominator,
            evidence_ids=evidence_by_metric[metric],
        )
        for metric, item in by_name.items()
    ]
    results.append(
        MetricAcceptance(
            metric=MetricId.DYNAMIC_TOOL_CALL_BUDGET,
            value=float(max_dynamic_calls),
            threshold=10.0,
            comparator="lte",
            passed=max_dynamic_calls <= 10,
            numerator=1,
            denominator=1,
            evidence_ids=evidence_by_metric[MetricId.DYNAMIC_TOOL_CALL_BUDGET],
        )
    )
    return tuple(sorted(results, key=lambda item: item.metric.value))


def _comparator(value: str) -> Literal["gte", "lte"]:
    if value == "gte":
        return "gte"
    if value == "lte":
        return "lte"
    raise ValueError(f"unsupported metric comparator: {value}")
