"""Confusion-matrix calculations for asset-level risk evaluation."""

from __future__ import annotations

from agentshield.agentguard.detection_core.evaluation.models import (
    AssetEvaluation,
    AssetRiskMetrics,
    ClassificationOutcome,
)


def _divide(numerator: int, denominator: int) -> float | None:
    return numerator / denominator if denominator else None


def calculate_metrics(assets: tuple[AssetEvaluation, ...]) -> AssetRiskMetrics:
    total = len(assets)
    discovered = sum(item.discovered for item in assets)
    completed = sum(item.outcome is not ClassificationOutcome.INCOMPLETE for item in assets)
    risky = sum(item.ground_truth_risky for item in assets)
    safe = total - risky
    tp = sum(item.outcome is ClassificationOutcome.TP for item in assets)
    tn = sum(item.outcome is ClassificationOutcome.TN for item in assets)
    fp = sum(item.outcome is ClassificationOutcome.FP for item in assets)
    fn = sum(item.outcome is ClassificationOutcome.FN for item in assets)
    classification_total = tp + tn + fp + fn
    accuracy = _divide(tp + tn, classification_total)
    precision = _divide(tp, tp + fp)
    recall = _divide(tp, tp + fn)
    false_positive_rate = _divide(fp, fp + tn)
    false_negative_rate = _divide(fn, tp + fn)
    discovery_rate = discovered / total if total else 0.0
    inventory_miss_rate = 1.0 - discovery_rate
    complete = completed == total
    return AssetRiskMetrics(
        total_assets=total,
        discovered_assets=discovered,
        completed_assets=completed,
        ground_truth_risky=risky,
        ground_truth_safe=safe,
        tp=tp,
        tn=tn,
        fp=fp,
        fn=fn,
        accuracy=accuracy,
        precision=precision,
        recall=recall,
        false_positive_rate=false_positive_rate,
        false_negative_rate=false_negative_rate,
        asset_discovery_rate=discovery_rate,
        asset_inventory_miss_rate=inventory_miss_rate,
        accuracy_at_least_95=(accuracy >= 0.95) if complete and accuracy is not None else None,
        false_negative_rate_below_5=(false_negative_rate < 0.05)
        if complete and false_negative_rate is not None
        else None,
    )
