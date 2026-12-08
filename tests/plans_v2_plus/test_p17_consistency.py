from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.input_context.models import (
    McpObjectKind,
    ResolutionStatus,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection import (
    DynamicCandidateLifecycle,
    McpDeploymentUnitDiscovery,
    McpObjectBinding,
    McpRepositoryScanCoordinator,
    McpSourceDetectionService,
    OwnershipStatus,
    RepositoryScanStatus,
)
from agentshield.agentguard.security_pipeline.platform.executors import StaticScanExecutor
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.llm.base import LlmPurpose
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import LlmReviewStatus
from agentshield.agentguard.security_pipeline.platform.llm.review.service import DetectionReviewService
from agentshield.agentguard.security_pipeline.platform.models import (
    QueueName,
    ScanTask,
    TaskBudget,
    TaskStatus,
)
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.versions import ExecutableRuleBundleRegistry
from agentshield.agentguard.tests.plans_v2.m05_helpers import make_mcp_context


def _source() -> str:
    return """
from fastmcp import FastMCP
import subprocess

alpha = FastMCP("alpha")
beta = FastMCP("beta")

@alpha.tool()
def lookup(query: str):
    return query

@beta.tool()
def execute(command: str):
    return subprocess.run(command, shell=True)

alpha.run()
beta.run()
"""


class _CountingDetector:
    def __init__(self) -> None:
        self.delegate = McpSourceDetectionService()
        self.calls = 0

    def scan_plan(self, plan: Any) -> Any:
        self.calls += 1
        return self.delegate.scan_plan(plan)


def test_repository_pipeline_analyzes_once_and_projects_owned_evidence(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    service = McpSourceDetectionService()
    plan = service.frameworks.build_plan(context)
    detector = _CountingDetector()

    report = McpRepositoryScanCoordinator(detector).scan_plan(plan)

    assert detector.calls == 1
    assert report.scan_result_id == report.decision.scan_result_id
    assert report.aggregate_decision.decision_id == report.decision.canonical_decision_id
    assert len({item.object_id for item in report.evidence_ownership}) == len(
        report.evidence_ownership
    )
    projected_ids = {
        finding.finding_id
        for server in report.server_results
        if server.scan
        for finding in server.scan.findings
    }
    expected_projected = {
        item.object_id
        for item in report.evidence_ownership
        if item.object_kind == "finding" and item.owner_scope.value in {"server", "shared"}
    }
    assert projected_ids == expected_projected
    assert all(item.projected_from_repository for item in report.server_results)
    assert all(
        candidate.server_id and candidate.owner_scope == "server"
        for candidate in report.aggregate_scan.dynamic_candidates
    )
    command_candidates = tuple(
        candidate
        for candidate in report.aggregate_scan.dynamic_candidates
        if candidate.kind.value == "command"
    )
    assert command_candidates
    assert all(candidate.source_finding_ids for candidate in command_candidates)
    assert all(candidate.source_rule_ids for candidate in command_candidates)
    assert all(candidate.source_root_causes for candidate in command_candidates)
    assert all(candidate.source_cluster_ids for candidate in command_candidates)


def test_ambiguous_binding_is_repository_partial_without_polluting_every_server(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(
        tmp_path,
        {
            "service.py": """
from fastmcp import FastMCP
alpha = FastMCP("alpha")
beta = FastMCP("beta")
def loose(value: str):
    return value
alpha.run()
beta.run()
"""
        },
    )
    service = McpSourceDetectionService()
    original = service.frameworks.build_plan(context)
    plan = original.model_copy(
        update={
            "bindings": (
                McpObjectBinding(
                    kind=McpObjectKind.TOOL,
                    name="loose",
                    handler_symbol="loose",
                    source_file="service.py",
                    source_line=5,
                    parameters=("value",),
                    resolution_status=ResolutionStatus.RESOLVED,
                ),
            )
        }
    )

    manifest = McpDeploymentUnitDiscovery().discover(plan)
    report = McpRepositoryScanCoordinator(service).scan_plan(plan)

    assert len(manifest.deployment_units) == 2
    assert manifest.binding_ownership[0].status is OwnershipStatus.AMBIGUOUS
    assert all(
        "ambiguous server ownership" not in reason
        for unit in manifest.deployment_units
        for reason in unit.unresolved_reasons
    )
    assert report.status is RepositoryScanStatus.PARTIAL
    assert report.analysis_incomplete
    assert report.decision.analysis_incomplete
    assert report.decision.score == 0
    assert "ANALYSIS_INCOMPLETE" in report.decision.gate_reason_codes
    assert "DETERMINISTIC_POLICY_DECISION" in report.decision.gate_reason_codes
    assert "MANUAL_REVIEW_BY_UNCERTAINTY" not in report.decision.gate_reason_codes
    assert all(item.status is RepositoryScanStatus.COMPLETE for item in report.server_results)


class _NoLegacyScanDetector(McpSourceDetectionService):
    def scan(self, context: Any) -> Any:
        raise AssertionError("legacy whole-repository scan must not be called")


def test_static_executor_uses_repository_result_as_the_only_decision_source(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    task = ScanTask(
        task_id=f"task_{context.resolved_input.target_hash[:24]}",
        target_type=TargetType.MCP_SOURCE,
        target_hash=context.resolved_input.target_hash,
        rule_version="rules-bundle-1.1.0",
        scoring_version="mcp-scoring-1.1.0",
        status=TaskStatus.RUNNING,
        queue=QueueName.STATIC,
        operator="p17-test",
        input_reference="staged-input",
        budget=TaskBudget(),
    )
    executor = StaticScanExecutor(
        StagedInputStore(tmp_path / "staging"),
        tmp_path / "workspaces",
        mcp_detector=_NoLegacyScanDetector(),
    )

    result = executor._scan_mcp_source(task, context)
    repository = result.evidence.mcp_repository_report

    assert repository is not None
    assert result.decision.decision_id == repository.aggregate_decision.decision_id
    assert result.decision.decision_id == repository.decision.canonical_decision_id
    assert result.evidence.findings == repository.aggregate_scan.findings
    assert result.evidence.dynamic_candidates == repository.aggregate_scan.dynamic_candidates
    report = ReportGenerator().generate(result)
    assert set(report.reachability_summary) >= {
        "formal_findings",
        "candidate_findings",
        "informational_findings",
        "taint_paths",
        "instruction_flows",
    }
    assert report.analysis_summary["scan_result_id"] == repository.scan_result_id
    assert report.analysis_summary["analysis_incomplete"] == repository.analysis_incomplete
    assert set(report.versions.engine_versions) == {
        "regex",
        "ast",
        "dependency",
        "taint",
        "protocol",
        "yara",
        "semantic",
    }
    ledger = {str(item["engine"]): item for item in report.versions.executed_components}
    assert set(ledger) >= {
        "regex",
        "ast",
        "dependency",
        "taint",
        "protocol",
        "yara",
        "semantic",
        "llm_detection_review",
        "llm_resolution_advice",
        "dynamic_validation",
    }
    assert ledger["dynamic_validation"]["status"] in {"planned", "skipped"}


def test_classification_only_mcp_scan_never_invokes_or_emits_gate_outputs(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    task = ScanTask(
        task_id=f"task_{context.resolved_input.target_hash[:24]}",
        target_type=TargetType.MCP_SOURCE,
        target_hash=context.resolved_input.target_hash,
        detection_mode=DetectionMode.CLASSIFICATION_ONLY,
        rule_version="rules-bundle-1.1.0",
        scoring_version="mcp-scoring-1.1.0",
        status=TaskStatus.RUNNING,
        queue=QueueName.STATIC,
        operator="p17-test",
        input_reference="staged-input",
        budget=TaskBudget(),
    )
    executor = StaticScanExecutor(
        StagedInputStore(tmp_path / "staging"),
        tmp_path / "workspaces",
    )

    result = executor._scan_mcp_source(task, context)
    repository = result.evidence.mcp_repository_report
    report = ReportGenerator().generate(result)

    assert result.decision is None
    assert result.llm_detection_review is None
    assert result.resolution_advice is None
    assert repository is not None
    assert repository.aggregate_decision is None
    assert repository.decision is None
    assert all(item.decision is None for item in repository.server_results)
    assert report.detection_mode is DetectionMode.CLASSIFICATION_ONLY
    assert report.recommendation == "CLASSIFICATION_ONLY"
    assert not report.hard_block
    assert report.decision_hash is None
    assert {str(item["engine"]) for item in report.versions.executed_components}.isdisjoint(
        {"llm_detection_review", "llm_resolution_advice"}
    )


def test_registered_mcp_versions_are_the_versions_that_execute(tmp_path: Path) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    executed = {
        item.engine: item.engine_version
        for item in McpSourceDetectionService().scan(context).engine_runs
    }
    registered = ExecutableRuleBundleRegistry().resolve(
        "rules-bundle-1.1.0",
        target_type=TargetType.MCP_SOURCE,
        scoring_version="mcp-scoring-1.1.0",
    )

    assert set(executed) == {
        "regex",
        "ast",
        "dependency",
        "taint",
        "protocol",
        "yara",
        "semantic",
    }
    assert registered.engines == executed


class _PartialProvider:
    def __init__(self) -> None:
        self.calls = 0

    def complete_json(
        self,
        *,
        purpose: LlmPurpose,
        model: str,
        system_prompt: str,
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        assert purpose is LlmPurpose.DETECTION_REVIEW
        assert model and system_prompt and timeout_seconds
        self.calls += 1
        if self.calls == 2:
            raise TimeoutError
        return {
            "reviews": [
                {
                    "finding_id": item["finding_id"],
                    "verdict": "CONFIRMED",
                    "probability": 0.8,
                    "reason": "the bounded evidence supports this root cause",
                    "supporting_evidence_refs": item["evidence_refs"],
                    "contradicting_evidence_refs": [],
                }
                for item in payload["findings"]
            ]
        }


def test_llm_partial_status_exposes_recomputable_subject_coverage(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    scan = McpSourceDetectionService().scan(context)
    assert scan.cluster_result is not None
    review = DetectionReviewService(
        enabled=True,
        data_egress_allowed=True,
        model="review-model",
        provider=_PartialProvider(),
        max_findings_per_batch=1,
    ).review(
        scan.formal_findings,
        {},
        scan.instruction_flows,
        scan.cluster_result.clusters,
    )

    assert review.status is LlmReviewStatus.PARTIAL
    assert review.eligible_subject_count > review.reviewed_subject_count > 0
    assert review.failed_subject_count == (
        review.eligible_subject_count - review.reviewed_subject_count
    )
    assert review.coverage_ratio == (review.reviewed_subject_count / review.eligible_subject_count)
    assert review.audit["coverage_ratio"] == review.coverage_ratio


def test_dynamic_candidate_requires_exact_owner_and_execution_scope(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    report = McpSourceDetectionService().scan_repository(context)
    candidate = report.aggregate_scan.dynamic_candidates[0]

    with pytest.raises(PermissionError, match="execution scope"):
        DynamicCandidateLifecycle.start(candidate)
    scheduled = DynamicCandidateLifecycle.schedule(
        candidate,
        execution_scope_id="execution-scope-for-p17-test",
    )
    running = DynamicCandidateLifecycle.start(scheduled)
    completed = DynamicCandidateLifecycle.complete(
        running,
        result_refs=("dynamic-result:p17",),
    )

    assert completed.status.value == "completed"
    assert completed.result_refs == ("dynamic-result:p17",)


class _AdviceProvider:
    def complete_json(
        self,
        *,
        purpose: LlmPurpose,
        model: str,
        system_prompt: str,
        payload: dict[str, Any],
        timeout_seconds: float,
    ) -> dict[str, Any]:
        assert purpose is LlmPurpose.RESOLUTION_ADVICE
        assert model and system_prompt and timeout_seconds
        finding_id = payload["findings"][0]["finding_id"]
        return {
            "summary": "Remediate the scoped root cause and keep the decision frozen.",
            "recommended_actions": [
                {
                    "action_type": "KEEP_BLOCKED",
                    "title": "Remediate the affected MCP server",
                    "rationale": "The cited root cause remains active.",
                    "evidence_refs": [finding_id],
                    "verification": "Rescan the cited server and root-cause cluster.",
                    "automatically_executed": False,
                }
            ],
            "review_questions": [],
            "verification_steps": ["Rescan after remediation."],
            "residual_risks": [],
            "confidence": 0.8,
        }


def test_advice_is_scoped_to_server_and_root_cause_without_changing_gate(
    tmp_path: Path,
) -> None:
    context = make_mcp_context(tmp_path, {"service.py": _source()})
    repository = McpSourceDetectionService().scan_repository(context)
    scan = repository.aggregate_scan
    assert scan.cluster_result is not None
    frozen_id = repository.aggregate_decision.decision_id
    advice = ResolutionAdviceService(
        enabled=True,
        data_egress_allowed=True,
        model="advice-model",
        provider=_AdviceProvider(),
    ).generate(
        target_hash=scan.target_hash,
        frozen_decision=repository.aggregate_decision,
        findings=scan.formal_findings,
        clusters=scan.cluster_result.clusters,
        finding_owners={
            item.object_id: item.server_ids
            for item in repository.evidence_ownership
            if item.object_kind == "finding"
        },
    )

    assert advice.recommended_actions[0].server_ids
    assert advice.recommended_actions[0].cluster_ids
    assert advice.based_on_server_ids
    assert advice.based_on_cluster_ids
    assert repository.aggregate_decision.decision_id == frozen_id
