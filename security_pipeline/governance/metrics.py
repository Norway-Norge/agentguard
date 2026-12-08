"""Automated M08 acceptance metrics and release-blocking thresholds."""

from __future__ import annotations

from collections.abc import Callable

from agentshield.agentguard.security_pipeline.governance.models import (
    MetricObservation,
    MetricResult,
    PerformanceObservation,
    ReleaseMetrics,
    ReproducibilityObservation,
)

_THRESHOLDS: dict[str, tuple[float, str]] = {
    "deterministic_static_precision": (0.90, "gte"),
    "complete_taint_precision": (0.95, "gte"),
    "sanitizer_wrong_clean_rate": (0.00, "lte"),
    "unknown_safe_misclassification_rate": (0.00, "lte"),
    "hard_block_recall": (0.99, "gte"),
    "high_privilege_false_block_rate": (0.01, "lte"),
    "dynamic_mcp_false_positive_rate": (0.03, "lte"),
    "mcp_enumeration_completeness": (1.00, "gte"),
    "medium_repository_seconds": (60.0, "lte"),
    "report_reproducibility": (1.00, "gte"),
    "calculation_trace_completeness": (1.00, "gte"),
}


def _ratio(
    observations: tuple[MetricObservation, ...],
    metric: str,
    numerator: Callable[[MetricObservation], bool],
    denominator: Callable[[MetricObservation], bool],
) -> tuple[float, int, int]:
    scoped = tuple(item for item in observations if item.metric == metric and denominator(item))
    count = sum(1 for item in scoped if numerator(item))
    return (count / len(scoped) if scoped else 0.0, count, len(scoped))


def _result(metric: str, value: float, numerator: int, denominator: int) -> MetricResult:
    threshold, comparator = _THRESHOLDS[metric]
    passed = denominator > 0 and (value >= threshold if comparator == "gte" else value <= threshold)
    return MetricResult(
        metric=metric,
        value=round(value, 6),
        threshold=threshold,
        comparator=comparator,
        passed=passed,
        numerator=numerator,
        denominator=denominator,
    )


class AcceptanceMetricGate:
    """Calculate every release metric from raw automated observations."""

    @classmethod
    def calculate(
        cls,
        *,
        observations: tuple[MetricObservation, ...],
        performance: tuple[PerformanceObservation, ...],
        reproducibility: tuple[ReproducibilityObservation, ...],
    ) -> ReleaseMetrics:
        results: list[MetricResult] = []
        for source_metric, result_metric in (
            ("deterministic_static", "deterministic_static_precision"),
            ("complete_taint", "complete_taint_precision"),
        ):
            value, numerator, denominator = _ratio(
                observations,
                source_metric,
                lambda item: item.expected_positive and item.observed_positive,
                lambda item: item.observed_positive,
            )
            results.append(_result(result_metric, value, numerator, denominator))

        for source_metric, result_metric in (
            ("sanitizer_wrong_clean", "sanitizer_wrong_clean_rate"),
            ("unknown_safe", "unknown_safe_misclassification_rate"),
            ("high_privilege_block", "high_privilege_false_block_rate"),
            ("dynamic_mcp", "dynamic_mcp_false_positive_rate"),
        ):
            value, numerator, denominator = _ratio(
                observations,
                source_metric,
                lambda item: not item.expected_positive and item.observed_positive,
                lambda item: not item.expected_positive,
            )
            results.append(_result(result_metric, value, numerator, denominator))

        for source_metric, result_metric in (
            ("hard_block", "hard_block_recall"),
            ("mcp_enumeration", "mcp_enumeration_completeness"),
        ):
            value, numerator, denominator = _ratio(
                observations,
                source_metric,
                lambda item: item.expected_positive and item.observed_positive,
                lambda item: item.expected_positive,
            )
            results.append(_result(result_metric, value, numerator, denominator))

        completed_performance = tuple(item for item in performance if item.completed)
        duration = (
            max((item.duration_seconds for item in completed_performance), default=float("inf"))
            if len(completed_performance) == len(performance)
            else float("inf")
        )
        results.append(
            _result(
                "medium_repository_seconds",
                duration,
                len(completed_performance),
                len(performance),
            )
        )

        reproducible = sum(1 for item in reproducibility if item.first_digest == item.replay_digest)
        reproduction_rate = reproducible / len(reproducibility) if reproducibility else 0.0
        results.append(
            _result(
                "report_reproducibility",
                reproduction_rate,
                reproducible,
                len(reproducibility),
            )
        )
        complete_traces = sum(1 for item in reproducibility if item.calculation_trace_complete)
        trace_rate = complete_traces / len(reproducibility) if reproducibility else 0.0
        results.append(
            _result(
                "calculation_trace_completeness",
                trace_rate,
                complete_traces,
                len(reproducibility),
            )
        )
        return ReleaseMetrics(
            results=tuple(results),
            performance=performance,
            correctness_observation_count=len(observations),
        )
