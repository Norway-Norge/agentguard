from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from pydantic import ValidationError

from agentshield.agentguard.detection_core.evaluation.metrics import calculate_metrics
from agentshield.agentguard.detection_core.evaluation.models import (
    AssetEvaluation,
    AssetGroundTruth,
    BenchmarkManifest,
    ClassificationOutcome,
    DynamicCoverage,
    EvaluationAssetType,
    EvaluationReport,
    EvaluationRequest,
    EvaluationRun,
    EvaluationStatus,
)
from agentshield.agentguard.detection_core.evaluation.service import (
    _coverage,
    _mcp_prediction,
    render_csv,
    render_markdown,
)
from agentshield.agentguard.detection_core.evaluation.storage import SQLiteEvaluationRepository
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import DynamicJobStatus


def _asset(
    asset_id: str,
    *,
    truth: bool,
    prediction: bool | None,
    outcome: ClassificationOutcome,
) -> AssetEvaluation:
    return AssetEvaluation(
        asset_id=asset_id,
        asset_type=(
            EvaluationAssetType.SKILL if asset_id.startswith("skill:") else EvaluationAssetType.MCP
        ),
        display_name=asset_id,
        ground_truth_risky=truth,
        discovered=True,
        dynamic_coverage=DynamicCoverage(
            total_candidates=0,
            required_candidates=0,
            completed_candidates=0,
            waived_candidates=0,
        ),
        analysis_complete=prediction is not None,
        predicted_risky=prediction,
        outcome=outcome,
    )


def _manifest() -> BenchmarkManifest:
    return BenchmarkManifest(
        benchmark_id="test-benchmark",
        ground_truth_version="1",
        expected_asset_count=2,
        assets=(
            AssetGroundTruth(
                asset_id="skill:one",
                asset_type=EvaluationAssetType.SKILL,
                display_name="one",
                ground_truth_risky=True,
            ),
            AssetGroundTruth(
                asset_id="mcp:two",
                asset_type=EvaluationAssetType.MCP,
                display_name="two",
                source_path="two/server.py",
                ground_truth_risky=False,
            ),
        ),
    )


def test_metrics_calculate_confusion_matrix_and_rates() -> None:
    assets = (
        _asset("skill:tp", truth=True, prediction=True, outcome=ClassificationOutcome.TP),
        _asset("skill:fn", truth=True, prediction=False, outcome=ClassificationOutcome.FN),
        _asset("mcp:tn", truth=False, prediction=False, outcome=ClassificationOutcome.TN),
        _asset("mcp:fp", truth=False, prediction=True, outcome=ClassificationOutcome.FP),
    )

    metrics = calculate_metrics(assets)

    assert (metrics.tp, metrics.tn, metrics.fp, metrics.fn) == (1, 1, 1, 1)
    assert metrics.accuracy == 0.5
    assert metrics.precision == 0.5
    assert metrics.recall == 0.5
    assert metrics.false_negative_rate == 0.5
    assert metrics.asset_inventory_miss_rate == 0.0
    assert metrics.accuracy_at_least_95 is False
    assert metrics.false_negative_rate_below_5 is False


def test_incomplete_assets_do_not_produce_acceptance_flags() -> None:
    assets = (
        _asset("skill:tp", truth=True, prediction=True, outcome=ClassificationOutcome.TP),
        _asset(
            "mcp:pending",
            truth=False,
            prediction=None,
            outcome=ClassificationOutcome.INCOMPLETE,
        ),
    )

    metrics = calculate_metrics(assets)

    assert metrics.completed_assets == 1
    assert metrics.accuracy == 1.0
    assert metrics.accuracy_at_least_95 is None
    assert metrics.false_negative_rate_below_5 is None


def test_dynamic_coverage_reuses_only_complete_exact_source_evidence() -> None:
    current = SimpleNamespace(
        job_id="dynamic_job_current",
        status=DynamicJobStatus.FAILED,
        authorization=SimpleNamespace(static_task_id="task_current"),
    )
    reusable = SimpleNamespace(
        job_id="dynamic_job_reusable",
        status=DynamicJobStatus.COMPLETED,
        authorization=SimpleNamespace(static_task_id="task_previous"),
    )
    result = SimpleNamespace(
        analysis_incomplete=False,
        dynamic_finding_ids=("finding_dynamic",),
        finding_status="confirmed",
        static_result_unchanged=False,
    )

    class Store:
        def find_latest(self, *, static_task_id: str, candidate_id: str) -> object:
            assert static_task_id == "task_current"
            assert candidate_id == "candidate_exact"
            return current

        def find_latest_completed_for_source(
            self,
            *,
            candidate_id: str,
            source_sha256: str,
        ) -> object:
            assert candidate_id == "candidate_exact"
            assert source_sha256 == "a" * 64
            return reusable

        def get_result(self, job_id: str) -> object:
            assert job_id == reusable.job_id
            return result

        def get_skill_result(self, job_id: str) -> None:
            raise AssertionError(job_id)

    coverage, confirmed, refs = _coverage(
        static_task_id="task_current",
        candidates=(SimpleNamespace(candidate_id="candidate_exact"),),
        waivers={},
        job_store=Store(),  # type: ignore[arg-type]
        skill=False,
        source_sha256="a" * 64,
    )

    assert coverage.complete
    assert coverage.completed_candidates == 1
    assert coverage.reused_candidate_ids == ("candidate_exact",)
    assert confirmed
    assert refs == (reusable.job_id, "finding_dynamic")


def test_dynamic_completion_without_confirmed_mcp_risk_is_not_confirmed() -> None:
    result = SimpleNamespace(
        analysis_incomplete=False,
        dynamic_finding_ids=("finding_observed",),
        finding_status="not_confirmed",
    )

    class Store:
        def find_latest(self, *, static_task_id: str, candidate_id: str) -> object:
            return SimpleNamespace(
                job_id="dynamic_job_safe",
                status=DynamicJobStatus.COMPLETED,
                authorization=SimpleNamespace(static_task_id=static_task_id),
            )

        def find_latest_completed_for_source(
            self,
            *,
            candidate_id: str,
            source_sha256: str,
        ) -> object | None:
            return None

        def get_result(self, job_id: str) -> object:
            return result

        def get_skill_result(self, job_id: str) -> None:
            raise AssertionError(job_id)

    coverage, confirmed, refs = _coverage(
        static_task_id="task_current",
        candidates=(SimpleNamespace(candidate_id="candidate_safe"),),
        waivers={},
        job_store=Store(),  # type: ignore[arg-type]
        skill=False,
        source_sha256="a" * 64,
    )

    assert coverage.complete
    assert coverage.completed_candidates == 1
    assert not confirmed
    assert refs == ("dynamic_job_safe", "finding_observed")


def test_confirmed_mcp_metadata_without_risk_override_is_not_risky() -> None:
    result = SimpleNamespace(
        analysis_incomplete=False,
        dynamic_finding_ids=("finding_contract_metadata",),
        finding_status="confirmed",
        static_result_unchanged=True,
    )

    class Store:
        def find_latest(self, *, static_task_id: str, candidate_id: str) -> object:
            return SimpleNamespace(
                job_id="dynamic_job_contract_metadata",
                status=DynamicJobStatus.COMPLETED,
                authorization=SimpleNamespace(static_task_id=static_task_id),
            )

        def find_latest_completed_for_source(
            self,
            *,
            candidate_id: str,
            source_sha256: str,
        ) -> object | None:
            return None

        def get_result(self, job_id: str) -> object:
            return result

        def get_skill_result(self, job_id: str) -> None:
            raise AssertionError(job_id)

    coverage, confirmed, refs = _coverage(
        static_task_id="task_current",
        candidates=(SimpleNamespace(candidate_id="candidate_contract_metadata"),),
        waivers={},
        job_store=Store(),  # type: ignore[arg-type]
        skill=False,
        source_sha256="a" * 64,
    )

    assert coverage.complete
    assert coverage.completed_candidates == 1
    assert not confirmed
    assert refs == (
        "dynamic_job_contract_metadata",
        "finding_contract_metadata",
    )


@pytest.mark.parametrize(
    ("static_score", "hard_block", "recommendation", "dynamic_confirmed", "expected"),
    (
        (0.0, False, "ALLOW_MONITORED", False, False),
        (0.0, False, "MANUAL_REVIEW", False, False),
        (0.0, False, "ALLOW_MONITORED", True, True),
        (10.0, False, "MANUAL_REVIEW", False, True),
        (0.0, True, "ALLOW_MONITORED", False, True),
    ),
)
def test_mcp_prediction_uses_confirmed_dynamic_risk_not_completion(
    static_score: float,
    hard_block: bool,
    recommendation: str,
    dynamic_confirmed: bool,
    expected: bool,
) -> None:
    assert (
        _mcp_prediction(
            static_score=static_score,
            hard_block=hard_block,
            recommendation=recommendation,
            dynamic_confirmed=dynamic_confirmed,
        )
        is expected
    )


def test_manifest_requires_exact_skill_bindings() -> None:
    with pytest.raises(ValidationError, match="exactly cover"):
        EvaluationRequest(
            manifest=_manifest(),
            skill_task_bindings={},
            mcp_repository_task_id="task_" + "a" * 24,
        )


def test_evaluation_storage_and_exports_round_trip(tmp_path) -> None:
    manifest = _manifest()
    request = EvaluationRequest(
        manifest=manifest,
        skill_task_bindings={"skill:one": "task_" + "b" * 24},
        mcp_repository_task_id="task_" + "c" * 24,
    )
    assets = (
        _asset("skill:one", truth=True, prediction=True, outcome=ClassificationOutcome.TP),
        _asset("mcp:two", truth=False, prediction=False, outcome=ClassificationOutcome.TN),
    )
    metrics = calculate_metrics(assets)
    report = EvaluationReport(
        evaluation_id="evaluation_" + "d" * 26,
        benchmark_id=manifest.benchmark_id,
        status=EvaluationStatus.FINALIZED,
        ground_truth_version=manifest.ground_truth_version,
        prediction_policy_version=request.prediction_policy_version,
        assets=assets,
        overall=metrics,
        skill_metrics=calculate_metrics((assets[0],)),
        mcp_metrics=calculate_metrics((assets[1],)),
        source_task_ids=("task_" + "b" * 24, "task_" + "c" * 24),
        finalized_at=datetime.now(UTC),
    )
    run = EvaluationRun(request=request, report=report)
    repository = SQLiteEvaluationRepository(tmp_path / "evaluation.db")
    try:
        repository.save(run)
        restored = repository.get(report.evaluation_id)
    finally:
        repository.close()

    assert restored == run
    assert "accuracy" in render_markdown(report).casefold()
    assert "skill:one" in render_csv(report)
