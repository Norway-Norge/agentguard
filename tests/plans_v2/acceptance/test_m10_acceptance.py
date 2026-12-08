from __future__ import annotations

from pathlib import Path

from agentshield.agentguard.security_pipeline.acceptance import MetricId, ReleaseOutcome
from agentshield.agentguard.security_pipeline.acceptance.models import MvpArea
from agentshield.agentguard.security_pipeline.common.enums import ModuleId, TaintState
from agentshield.agentguard.security_pipeline.governance.models import ReleaseStage
from agentshield.agentguard.security_pipeline.platform.application import PolicyGate
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.tests.plans_v2.m09_helpers import skill_result
from agentshield.agentguard.tests.plans_v2.m10_helpers import passing_acceptance


def test_full_m01_to_m10_acceptance_produces_formal_release() -> None:
    report = passing_acceptance()
    assert report.decision.outcome is ReleaseOutcome.FORMAL_RELEASE
    assert report.rule_release_stage is ReleaseStage.PRODUCTION
    assert report.rule_release_allowed
    assert {item.module_id for item in report.modules} == {
        item for item in ModuleId if item not in {ModuleId.M00, ModuleId.M10}
    }
    assert all(item.passed for item in report.modules)
    assert all(item.passed for item in report.milestones)


def test_all_four_mvp_areas_pass_with_frozen_public_contracts() -> None:
    report = passing_acceptance()
    assert {item.area for item in report.mvp} == set(MvpArea)
    assert all(item.passed for item in report.mvp)
    scan = ReportGenerator().generate(skill_result())
    assert scan.taint_paths
    assert all(
        path.state
        in {
            TaintState.TAINTED,
            TaintState.VALIDATED,
            TaintState.SANITIZED,
            TaintState.DECLASSIFIED,
            TaintState.UNKNOWN,
        }
        for path in scan.taint_paths
    )


def test_all_quantitative_targets_have_passing_automated_evidence() -> None:
    report = passing_acceptance()
    evidence = {item.evidence_id: item for item in report.evidence}
    assert {item.metric for item in report.metrics} == set(MetricId)
    assert all(item.passed for item in report.metrics)
    assert all(
        evidence[evidence_id].automated
        for metric in report.metrics
        for evidence_id in metric.evidence_ids
    )
    values = {item.metric: item.value for item in report.metrics}
    assert values[MetricId.DETERMINISTIC_STATIC_PRECISION] >= 0.90
    assert values[MetricId.COMPLETE_TAINT_PRECISION] >= 0.95
    assert values[MetricId.SANITIZER_WRONG_CLEAN_RATE] == 0
    assert values[MetricId.UNKNOWN_SAFE_MISCLASSIFICATION_RATE] == 0
    assert values[MetricId.HARD_BLOCK_RECALL] >= 0.99
    assert values[MetricId.HIGH_PRIVILEGE_FALSE_BLOCK_RATE] <= 0.01
    assert values[MetricId.DYNAMIC_MCP_FALSE_POSITIVE_RATE] <= 0.03
    assert values[MetricId.MCP_ENUMERATION_COMPLETENESS] == 1
    assert values[MetricId.MEDIUM_REPOSITORY_SECONDS] <= 60
    assert values[MetricId.DYNAMIC_TOOL_CALL_BUDGET] <= 10
    assert values[MetricId.REPORT_REPRODUCIBILITY] == 1
    assert values[MetricId.CALCULATION_TRACE_COMPLETENESS] == 1


def test_security_boundaries_and_full_traceability_pass() -> None:
    report = passing_acceptance()
    assert all(item.passed for item in report.security_checks)
    assert all(item.passed for item in report.integration_checks)
    assert all(item.passed for item in report.traceability_checks)
    assert all(item.reproducible for item in report.reproducibility)
    assert all(item.calculation_trace_complete for item in report.reproducibility)

    scan = ReportGenerator().generate(skill_result())
    gate = PolicyGate().evaluate(scan)
    assert gate.recommendation == scan.recommendation
    assert gate.hard_block == scan.hard_block


def test_acceptance_tree_contains_no_placeholder_scaffolds() -> None:
    root = (
        Path(__file__).parents[3]
        / "security_pipeline"
        / "acceptance"
    )
    assert not list(root.rglob(".gitkeep"))
    assert (root / "models.py").is_file()
    assert (root / "service.py").is_file()
    assert (root / "release.py").is_file()
