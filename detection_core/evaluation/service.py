"""Evaluate fused scan reports against an external asset ground-truth manifest."""

from __future__ import annotations

import csv
import io
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Protocol

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.detection_core.evaluation.metrics import calculate_metrics
from agentshield.agentguard.detection_core.evaluation.models import (
    AssetEvaluation,
    AssetGroundTruth,
    CandidateWaiver,
    ClassificationOutcome,
    DynamicCoverage,
    EvaluationAssetType,
    EvaluationReport,
    EvaluationRequest,
    EvaluationRun,
    EvaluationStatus,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import DynamicJob, DynamicJobStatus
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestCandidate
from agentshield.agentguard.security_pipeline.platform.models import ScanReport, ScanTask
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillDynamicCandidate,
    SkillDynamicNeed,
)


class PlatformReadRepository(Protocol):
    def get_task(self, task_id: str) -> ScanTask | None: ...

    def get_report(self, task_id: str) -> ScanReport | None: ...


class DynamicJobReadStore(Protocol):
    def find_latest(self, *, static_task_id: str, candidate_id: str) -> DynamicJob | None: ...

    def find_latest_completed_for_source(
        self,
        *,
        candidate_id: str,
        source_sha256: str,
    ) -> DynamicJob | None: ...

    def get_result(self, job_id: str) -> Any: ...

    def get_skill_result(self, job_id: str) -> Any: ...


class EvaluationWriteRepository(Protocol):
    def save(self, run: EvaluationRun) -> None: ...

    def get(self, evaluation_id: str) -> EvaluationRun | None: ...

    def list(self) -> tuple[EvaluationRun, ...]: ...


class EvaluationNotFoundError(LookupError):
    pass


class EvaluationIncompleteError(RuntimeError):
    def __init__(self, run: EvaluationRun) -> None:
        super().__init__("evaluation cannot be finalized until every asset is complete")
        self.run = run


_SKILL_RISK_RECOMMENDATIONS = {
    "SAFE_WITH_WARNING",
    "MANUAL_REVIEW",
    "DO_NOT_INSTALL",
}
_MCP_RISK_RECOMMENDATIONS = {
    "CONNECT_WITH_GUARDRAILS",
    "MANUAL_REVIEW",
    "BLOCK_CONNECTION",
}
_TERMINAL_FAILURES = {
    DynamicJobStatus.FAILED,
    DynamicJobStatus.CANCELLED,
    DynamicJobStatus.EXPIRED,
}


def _normalize_path(value: str) -> str:
    return value.replace("\\", "/").strip("/").casefold()


def _outcome(*, truth: bool, prediction: bool | None) -> ClassificationOutcome:
    if prediction is None:
        return ClassificationOutcome.INCOMPLETE
    if truth and prediction:
        return ClassificationOutcome.TP
    if truth:
        return ClassificationOutcome.FN
    if prediction:
        return ClassificationOutcome.FP
    return ClassificationOutcome.TN


def _mcp_prediction(
    *,
    static_score: float,
    hard_block: bool,
    recommendation: str,
    dynamic_confirmed: bool,
) -> bool:
    """Return the MCP asset risk label after static/dynamic fusion."""

    if static_score <= 0.0 and not dynamic_confirmed and not hard_block:
        return False
    return hard_block or recommendation in _MCP_RISK_RECOMMENDATIONS or dynamic_confirmed


def _coverage(
    *,
    static_task_id: str,
    candidates: Iterable[DynamicTestCandidate | SkillDynamicCandidate],
    waivers: dict[str, CandidateWaiver],
    job_store: DynamicJobReadStore,
    skill: bool,
    source_sha256: str,
) -> tuple[DynamicCoverage, bool, tuple[str, ...]]:
    selected = tuple(candidates)
    required: list[DynamicTestCandidate | SkillDynamicCandidate] = []
    waived = 0
    completed: list[str] = []
    incomplete: list[str] = []
    failed: list[str] = []
    analysis_incomplete: list[str] = []
    reused: list[str] = []
    dynamic_refs: list[str] = []
    dynamic_confirmed = False

    for candidate in selected:
        candidate_id = str(candidate.candidate_id)
        need = getattr(candidate, "dynamic_necessity", None)
        automatically_waived = skill and need in {
            SkillDynamicNeed.STATIC_SUFFICIENT,
            SkillDynamicNeed.NOT_APPLICABLE,
        }
        if automatically_waived or candidate_id in waivers:
            waived += 1
            continue
        required.append(candidate)
        job = job_store.find_latest(
            static_task_id=static_task_id,
            candidate_id=candidate_id,
        )
        reusable = job_store.find_latest_completed_for_source(
            candidate_id=candidate_id,
            source_sha256=source_sha256,
        )
        options = tuple(
            item
            for item in (job, reusable)
            if item is not None and (job is None or item is job or item.job_id != job.job_id)
        )
        selected_job: DynamicJob | None = None
        finding_ids: tuple[str, ...] = ()
        saw_incomplete_result = False
        for option in options:
            if option.status is not DynamicJobStatus.COMPLETED:
                continue
            if skill:
                result = job_store.get_skill_result(option.job_id)
                result_complete = result is not None and bool(result.analysis_complete)
                option_finding_ids = (
                    tuple(item.dynamic_finding_id for item in result.dynamic_findings)
                    if result is not None
                    else ()
                )
            else:
                result = job_store.get_result(option.job_id)
                result_complete = result is not None and not bool(result.analysis_incomplete)
                option_finding_ids = tuple(result.dynamic_finding_ids) if result is not None else ()
            if result_complete:
                selected_job = option
                finding_ids = option_finding_ids
                break
            saw_incomplete_result = True
        if selected_job is None:
            if saw_incomplete_result:
                analysis_incomplete.append(candidate_id)
            elif job is not None and job.status in _TERMINAL_FAILURES:
                failed.append(candidate_id)
            else:
                incomplete.append(candidate_id)
            continue
        dynamic_refs.append(selected_job.job_id)
        if selected_job.authorization.static_task_id != static_task_id:
            reused.append(candidate_id)
        completed.append(candidate_id)
        if finding_ids:
            # Completing a dynamic probe is coverage, not a risk verdict.
            # MCP results separate a confirmed candidate fact from a confirmed
            # risk override; protocol metadata may be true without being risky.
            if skill:
                dynamic_confirmed = True
            else:
                finding_status = getattr(result, "finding_status", None)
                finding_status_value = getattr(finding_status, "value", finding_status)
                confirmed_ids = getattr(result, "confirmed_dynamic_finding_ids", ())
                risk_confirmed = (
                    str(finding_status_value).casefold() == "confirmed"
                    or bool(confirmed_ids)
                ) and not bool(getattr(result, "static_result_unchanged", True))
                dynamic_confirmed = dynamic_confirmed or risk_confirmed
            dynamic_refs.extend(finding_ids)

    return (
        DynamicCoverage(
            total_candidates=len(selected),
            required_candidates=len(required),
            completed_candidates=len(completed),
            waived_candidates=waived,
            incomplete_candidate_ids=tuple(sorted(incomplete)),
            failed_candidate_ids=tuple(sorted(failed)),
            analysis_incomplete_candidate_ids=tuple(sorted(analysis_incomplete)),
            reused_candidate_ids=tuple(sorted(reused)),
        ),
        dynamic_confirmed,
        tuple(dict.fromkeys(dynamic_refs)),
    )


class AssetRiskEvaluationService:
    def __init__(
        self,
        *,
        platform_repository: PlatformReadRepository,
        dynamic_job_store: DynamicJobReadStore,
        evaluation_repository: EvaluationWriteRepository,
    ) -> None:
        self.platform_repository = platform_repository
        self.dynamic_job_store = dynamic_job_store
        self.evaluation_repository = evaluation_repository

    def create_or_refresh(self, request: EvaluationRequest) -> EvaluationRun:
        run = self._evaluate(request, finalized=False)
        self.evaluation_repository.save(run)
        return run

    def finalize(self, evaluation_id: str) -> EvaluationRun:
        stored = self.require(evaluation_id)
        run = self._evaluate(stored.request, finalized=True)
        if run.report.status is EvaluationStatus.INCOMPLETE:
            self.evaluation_repository.save(run)
            raise EvaluationIncompleteError(run)
        self.evaluation_repository.save(run)
        return run

    def require(self, evaluation_id: str) -> EvaluationRun:
        run = self.evaluation_repository.get(evaluation_id)
        if run is None:
            raise EvaluationNotFoundError(evaluation_id)
        return run

    def list(self) -> tuple[EvaluationRun, ...]:
        return self.evaluation_repository.list()

    def _evaluate(self, request: EvaluationRequest, *, finalized: bool) -> EvaluationRun:
        evaluation_id = stable_id(
            "evaluation",
            request.manifest.benchmark_id,
            request.manifest.ground_truth_version,
            request.skill_task_bindings,
            request.mcp_repository_task_id,
            request.prediction_policy_version,
        )
        waivers = {item.candidate_id: item for item in request.candidate_waivers}
        assets: list[AssetEvaluation] = []
        blockers: list[str] = []
        task_ids = tuple(
            dict.fromkeys(
                (
                    *request.skill_task_bindings.values(),
                    request.mcp_repository_task_id,
                )
            )
        )
        decision_hashes: list[str] = []

        for truth in request.manifest.assets:
            if truth.asset_type is not EvaluationAssetType.SKILL:
                continue
            task_id = request.skill_task_bindings[truth.asset_id]
            asset = self._evaluate_skill(truth, task_id, waivers)
            assets.append(asset)
            if asset.outcome is ClassificationOutcome.INCOMPLETE:
                blockers.append(f"{truth.asset_id}:analysis_incomplete")
            report = self.platform_repository.get_report(task_id)
            if report and report.decision_hash:
                decision_hashes.append(report.decision_hash)

        mcp_report = self.platform_repository.get_report(request.mcp_repository_task_id)
        mcp_assets = tuple(
            item for item in request.manifest.assets if item.asset_type is EvaluationAssetType.MCP
        )
        if mcp_report is None or mcp_report.mcp_repository_report is None:
            assets.extend(
                self._missing_asset(item, request.mcp_repository_task_id, "MCP_REPORT_MISSING")
                for item in mcp_assets
            )
            blockers.append("mcp_repository:report_missing")
        else:
            repository_report = mcp_report.mcp_repository_report
            if mcp_report.decision_hash:
                decision_hashes.append(mcp_report.decision_hash)
            matches: set[str] = set()
            for truth in mcp_assets:
                asset = self._evaluate_mcp(
                    truth,
                    request.mcp_repository_task_id,
                    mcp_report,
                    waivers,
                )
                assets.append(asset)
                if asset.server_id:
                    matches.add(asset.server_id)
                if asset.outcome is ClassificationOutcome.INCOMPLETE:
                    blockers.append(f"{truth.asset_id}:analysis_incomplete")
            discovered_server_ids = {
                item.server_id for item in repository_report.manifest.deployment_units
            }
            unexpected = sorted(discovered_server_ids - matches)
            if unexpected:
                blockers.append(f"mcp_repository:unexpected_servers={','.join(unexpected)}")

        order = {item.asset_id: index for index, item in enumerate(request.manifest.assets)}
        ordered = tuple(sorted(assets, key=lambda item: order[item.asset_id]))
        overall = calculate_metrics(ordered)
        skill_metrics = calculate_metrics(
            tuple(item for item in ordered if item.asset_type is EvaluationAssetType.SKILL)
        )
        mcp_metrics = calculate_metrics(
            tuple(item for item in ordered if item.asset_type is EvaluationAssetType.MCP)
        )
        blockers = list(dict.fromkeys(blockers))
        if blockers:
            status = EvaluationStatus.INCOMPLETE
        elif finalized:
            status = EvaluationStatus.FINALIZED
        else:
            status = EvaluationStatus.READY
        evaluation_report = EvaluationReport(
            evaluation_id=evaluation_id,
            benchmark_id=request.manifest.benchmark_id,
            status=status,
            ground_truth_version=request.manifest.ground_truth_version,
            prediction_policy_version=request.prediction_policy_version,
            assets=ordered,
            overall=overall,
            skill_metrics=skill_metrics,
            mcp_metrics=mcp_metrics,
            blocking_reasons=tuple(blockers),
            source_task_ids=task_ids,
            source_decision_hashes=tuple(dict.fromkeys(decision_hashes)),
            finalized_at=datetime.now(UTC) if status is EvaluationStatus.FINALIZED else None,
        )
        return EvaluationRun(request=request, report=evaluation_report)

    def _evaluate_skill(
        self,
        truth: AssetGroundTruth,
        task_id: str,
        waivers: dict[str, CandidateWaiver],
    ) -> AssetEvaluation:
        task = self.platform_repository.get_task(task_id)
        report = self.platform_repository.get_report(task_id)
        if task is None or report is None:
            return self._missing_asset(truth, task_id, "SKILL_REPORT_MISSING")
        reasons: list[str] = []
        if task.status.value != "completed":
            reasons.append(f"TASK_STATUS_{task.status.value.upper()}")
        if report.target_type.value != "skill":
            reasons.append("TARGET_TYPE_MISMATCH")
        if report.detection_mode.value == "classification_only":
            reasons.append("GATE_DECISION_MISSING")
        coverage, dynamic_confirmed, dynamic_refs = _coverage(
            static_task_id=task_id,
            candidates=report.skill_dynamic_candidates,
            waivers=waivers,
            job_store=self.dynamic_job_store,
            skill=True,
            source_sha256=report.target_hash,
        )
        if not coverage.complete:
            reasons.append("DYNAMIC_COVERAGE_INCOMPLETE")
        analysis_complete = not reasons
        prediction = (
            (
                report.hard_block
                or report.recommendation in _SKILL_RISK_RECOMMENDATIONS
                or dynamic_confirmed
            )
            if analysis_complete
            else None
        )
        evidence = tuple(
            dict.fromkeys(
                (
                    *(item.finding_id for item in report.findings if item.active),
                    *dynamic_refs,
                    *((report.decision_hash,) if report.decision_hash else ()),
                )
            )
        )
        return AssetEvaluation(
            asset_id=truth.asset_id,
            asset_type=truth.asset_type,
            display_name=truth.display_name,
            ground_truth_risky=truth.ground_truth_risky,
            discovered=True,
            static_task_id=task_id,
            target_hash=report.target_hash,
            static_recommendation=report.recommendation,
            final_recommendation=report.recommendation,
            final_score=report.overall_score,
            hard_block=report.hard_block,
            dynamic_confirmed=dynamic_confirmed,
            dynamic_coverage=coverage,
            analysis_complete=analysis_complete,
            predicted_risky=prediction,
            outcome=_outcome(truth=truth.ground_truth_risky, prediction=prediction),
            evidence_refs=evidence,
            reason_codes=tuple(reasons),
        )

    def _evaluate_mcp(
        self,
        truth: AssetGroundTruth,
        task_id: str,
        task_report: ScanReport,
        waivers: dict[str, CandidateWaiver],
    ) -> AssetEvaluation:
        repository = task_report.mcp_repository_report
        if repository is None or truth.source_path is None:
            return self._missing_asset(truth, task_id, "MCP_REPOSITORY_REPORT_MISSING")
        expected_path = _normalize_path(truth.source_path)
        units = tuple(
            unit
            for unit in repository.manifest.deployment_units
            if expected_path
            in {
                *(_normalize_path(item) for item in unit.entrypoints),
                *(_normalize_path(item) for item in unit.source_files),
            }
        )
        if len(units) != 1:
            code = "MCP_ASSET_NOT_DISCOVERED" if not units else "MCP_ASSET_AMBIGUOUS"
            return self._missing_asset(truth, task_id, code)
        unit = units[0]
        server_result = next(
            (item for item in repository.server_results if item.server_id == unit.server_id),
            None,
        )
        if server_result is None or server_result.scan is None or server_result.decision is None:
            return self._missing_asset(truth, task_id, "MCP_SERVER_RESULT_MISSING")

        ownership = {item.object_id: item.server_ids for item in repository.evidence_ownership}
        candidates = tuple(
            candidate
            for candidate in task_report.dynamic_candidates
            if candidate.server_id == unit.server_id
            or unit.server_id in ownership.get(candidate.candidate_id, ())
        )
        unowned = tuple(
            candidate
            for candidate in task_report.dynamic_candidates
            if candidate.owner_scope == "unowned" and candidate.candidate_id not in waivers
        )
        coverage, dynamic_confirmed, dynamic_refs = _coverage(
            static_task_id=task_id,
            candidates=candidates,
            waivers=waivers,
            job_store=self.dynamic_job_store,
            skill=False,
            source_sha256=task_report.target_hash,
        )
        reasons: list[str] = []
        if server_result.status.value != "complete" or server_result.analysis_incomplete:
            reasons.append("MCP_SERVER_ANALYSIS_INCOMPLETE")
        if not coverage.complete:
            reasons.append("DYNAMIC_COVERAGE_INCOMPLETE")
        if unowned:
            reasons.append("UNOWNED_DYNAMIC_CANDIDATES")
        analysis_complete = not reasons
        recommendation = str(server_result.decision.recommendation)
        prediction = (
            _mcp_prediction(
                static_score=float(server_result.decision.total_score),
                hard_block=server_result.decision.hard_block,
                recommendation=recommendation,
                dynamic_confirmed=dynamic_confirmed,
            )
            if analysis_complete
            else None
        )
        evidence = tuple(
            dict.fromkeys(
                (
                    *(item.finding_id for item in server_result.scan.findings if item.active),
                    *dynamic_refs,
                    server_result.decision.decision_id,
                )
            )
        )
        return AssetEvaluation(
            asset_id=truth.asset_id,
            asset_type=truth.asset_type,
            display_name=truth.display_name,
            ground_truth_risky=truth.ground_truth_risky,
            discovered=True,
            static_task_id=task_id,
            target_hash=server_result.target_hash,
            server_id=unit.server_id,
            static_recommendation=recommendation,
            final_recommendation="DYNAMIC_CONFIRMED" if dynamic_confirmed else recommendation,
            final_score=server_result.decision.total_score,
            hard_block=server_result.decision.hard_block,
            dynamic_confirmed=dynamic_confirmed,
            dynamic_coverage=coverage,
            analysis_complete=analysis_complete,
            predicted_risky=prediction,
            outcome=_outcome(truth=truth.ground_truth_risky, prediction=prediction),
            evidence_refs=evidence,
            reason_codes=tuple(reasons),
        )

    @staticmethod
    def _missing_asset(
        truth: AssetGroundTruth,
        task_id: str | None,
        reason: str,
    ) -> AssetEvaluation:
        return AssetEvaluation(
            asset_id=truth.asset_id,
            asset_type=truth.asset_type,
            display_name=truth.display_name,
            ground_truth_risky=truth.ground_truth_risky,
            discovered=False,
            static_task_id=task_id,
            dynamic_coverage=DynamicCoverage(
                total_candidates=0,
                required_candidates=0,
                completed_candidates=0,
                waived_candidates=0,
            ),
            analysis_complete=False,
            predicted_risky=None,
            outcome=ClassificationOutcome.INCOMPLETE,
            reason_codes=(reason,),
        )


def render_csv(report: EvaluationReport) -> str:
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(
        (
            "asset_id",
            "asset_type",
            "ground_truth_risky",
            "predicted_risky",
            "outcome",
            "final_score",
            "final_recommendation",
            "dynamic_complete",
            "reason_codes",
        )
    )
    for item in report.assets:
        writer.writerow(
            (
                item.asset_id,
                item.asset_type.value,
                item.ground_truth_risky,
                item.predicted_risky,
                item.outcome.value,
                item.final_score,
                item.final_recommendation,
                item.dynamic_coverage.complete,
                "|".join(item.reason_codes),
            )
        )
    return output.getvalue()


def render_markdown(report: EvaluationReport) -> str:
    metrics = report.overall

    def percent(value: float | None) -> str:
        return "N/A" if value is None else f"{value * 100:.2f}%"

    lines = [
        f"# Asset Risk Evaluation: {report.benchmark_id}",
        "",
        f"- Status: `{report.status.value}`",
        f"- Evaluation: `{report.evaluation_id}`",
        f"- Scope: `{report.evaluation_scope}`",
        f"- Assets: {metrics.completed_assets}/{metrics.total_assets} complete",
        f"- TP/TN/FP/FN: {metrics.tp}/{metrics.tn}/{metrics.fp}/{metrics.fn}",
        f"- Accuracy: {percent(metrics.accuracy)}",
        f"- Precision: {percent(metrics.precision)}",
        f"- Recall: {percent(metrics.recall)}",
        f"- False-negative rate: {percent(metrics.false_negative_rate)}",
        "",
        "| Asset | Type | Truth | Prediction | Outcome | Score | Recommendation |",
        "|---|---|---:|---:|---|---:|---|",
    ]
    for item in report.assets:
        prediction = "incomplete" if item.predicted_risky is None else str(item.predicted_risky)
        score = "N/A" if item.final_score is None else f"{item.final_score:.2f}"
        lines.append(
            f"| {item.asset_id} | {item.asset_type.value} | "
            f"{item.ground_truth_risky} | {prediction} | {item.outcome.value} | "
            f"{score} | {item.final_recommendation or 'N/A'} |"
        )
    if report.blocking_reasons:
        lines.extend(("", "## Blocking reasons", ""))
        lines.extend(f"- `{item}`" for item in report.blocking_reasons)
    return "\n".join(lines) + "\n"
