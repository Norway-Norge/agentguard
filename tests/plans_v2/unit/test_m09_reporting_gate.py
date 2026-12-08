from __future__ import annotations

import pytest

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.security_pipeline.common.contracts import TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import (
    DetectionMode,
    ProofStatus,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.intent import IntentAssessmentService
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import ToolSnapshotSet
from agentshield.agentguard.security_pipeline.mcp.risk_gate import McpRiskGateService
from agentshield.agentguard.security_pipeline.platform.application import PolicyGate
from agentshield.agentguard.security_pipeline.platform.models import (
    BaselineApproval,
    ReportFormat,
    ScanEvidenceBundle,
    ScanTask,
    StoredScanResult,
)
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator, ReportRenderer
from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskGateService
from agentshield.agentguard.tests.plans_v2.m04_helpers import cluster_result, exact_baseline, make_skill_raw
from agentshield.agentguard.tests.plans_v2.m06_helpers import read_only_tool
from agentshield.agentguard.tests.plans_v2.m07_helpers import TARGET_HASH as MCP_TARGET_HASH
from agentshield.agentguard.tests.plans_v2.m07_helpers import make_mcp_raw, mcp_cluster_result
from agentshield.agentguard.tests.plans_v2.m09_helpers import (
    NOW,
    running_skill_task,
    skill_result,
)


def test_json_sarif_and_markdown_have_identical_risk_conclusion() -> None:
    report = ReportGenerator().generate(skill_result())
    renderer = ReportRenderer()

    json_report = renderer.render(report, ReportFormat.JSON)
    sarif = renderer.render(report, ReportFormat.SARIF)
    markdown = renderer.render(report, ReportFormat.MARKDOWN)

    assert isinstance(json_report, dict)
    assert isinstance(sarif, dict)
    assert isinstance(markdown, str)
    properties = sarif["runs"][0]["properties"]
    assert json_report["recommendation"] == properties["recommendation"]
    assert json_report["overall_score"] == properties["overallScore"]
    assert f"Recommendation: {report.recommendation}" in markdown
    assert f"Overall score: {report.overall_score}" in markdown


def test_all_formats_contain_the_same_finding_and_evidence_identifier() -> None:
    report = ReportGenerator().generate(skill_result())
    renderer = ReportRenderer()
    finding = report.findings[0]
    evidence_id = finding.evidence[0].evidence_id
    json_report = renderer.render(report, ReportFormat.JSON)
    sarif = renderer.render(report, ReportFormat.SARIF)
    markdown = renderer.render(report, ReportFormat.MARKDOWN)

    assert finding.finding_id in str(json_report)
    assert finding.finding_id in str(sarif)
    assert finding.finding_id in markdown
    assert evidence_id in str(json_report)
    assert evidence_id in str(sarif)
    assert evidence_id in markdown


def test_each_hard_block_locates_a_persisted_finding_or_call() -> None:
    report = ReportGenerator().generate(skill_result())
    finding_ids = {item.finding_id for item in report.findings}
    call_ids = {item.call_id for item in report.dynamic_invocations if item.call_id is not None}

    assert report.hard_block
    assert report.hard_block_reasons
    assert all(
        set(item.finding_ids) <= finding_ids and set(item.call_ids) <= call_ids
        for item in report.hard_block_reasons
    )


def test_report_includes_every_decision_calculation_trace_entry() -> None:
    result = skill_result()
    report = ReportGenerator().generate(result)
    expected = {
        *result.decision.calculation_trace,
        *(
            trace
            for item in result.decision.finding_confidences
            for trace in item.calculation_trace
        ),
        *(trace for item in result.decision.cluster_scores for trace in item.calculation_trace),
    }

    assert set(report.calculation_trace) == expected
    assert report.trace_coverage.expected_trace_ids == report.trace_coverage.included_trace_ids


def test_transform_is_rendered_as_transform_and_never_as_sanitizer() -> None:
    raw = make_skill_raw()
    assert raw.taint_path is not None
    transform = TaintStep(
        kind=TaintStepKind.TRANSFORM,
        location="src/action.py:9",
        input_labels=raw.labels,
        output_labels=raw.labels,
        input_state=TaintState.TAINTED,
        output_state=TaintState.TAINTED,
        confidence=0.9,
        rule_id="S-TRANSFORM-REPORT",
        evidence_refs=("transform:evidence",),
    )
    path = TaintPathContract(
        **{
            **raw.taint_path.model_dump(),
            "steps": (*raw.taint_path.steps, transform),
        }
    )
    clustered = cluster_result(raw.model_copy(update={"taint_path": path}))
    decision = SkillRiskGateService().decide(clustered, now=NOW)
    result = StoredScanResult(
        task=running_skill_task(),
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=(path,),
        ),
        decision=decision,
        rule_bundle_version="rules-1.1.0",
    )
    markdown = ReportRenderer().render(ReportGenerator().generate(result), ReportFormat.MARKDOWN)

    assert isinstance(markdown, str)
    assert "transform:" in markdown
    assert "sanitizer:" not in markdown


def test_unknown_taint_is_explicitly_not_safe_in_report() -> None:
    raw = make_skill_raw(
        treatment=TaintStepKind.GUARD,
        treatment_proof=ProofStatus.UNPROVEN,
    )
    clustered = cluster_result(raw)
    decision = SkillRiskGateService().decide(clustered, now=NOW)
    assert raw.taint_path is not None
    result = StoredScanResult(
        task=running_skill_task(),
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=(raw.taint_path,),
        ),
        decision=decision,
        rule_bundle_version="rules-1.1.0",
    )
    report = ReportGenerator().generate(result)
    markdown = ReportRenderer().render(report, ReportFormat.MARKDOWN)

    assert report.analysis_notes[0].unknown_reason
    assert isinstance(markdown, str)
    assert "UNKNOWN remains unsafe/undetermined" in markdown


def test_policy_gate_recommendation_is_exactly_the_report_recommendation() -> None:
    report = ReportGenerator().generate(skill_result())
    result = PolicyGate().evaluate(report)
    assert result.recommendation == report.recommendation
    assert result.hard_block == report.hard_block


def test_classification_report_has_no_gate_decision_and_cannot_be_enforced() -> None:
    gated = skill_result()
    task = ScanTask.model_validate(
        gated.task.model_copy(
            update={"detection_mode": DetectionMode.CLASSIFICATION_ONLY}
        ).model_dump(mode="json")
    )
    assessment = IntentAssessmentService().assess(
        target_hash=task.target_hash,
        findings=gated.evidence.findings,
    )
    result = StoredScanResult(
        task=task,
        evidence=gated.evidence,
        intent_assessment=assessment,
        rule_bundle_version=gated.rule_bundle_version,
    )

    report = ReportGenerator().generate(result)

    assert report.recommendation == "CLASSIFICATION_ONLY"
    assert report.decision_hash is None
    assert not report.hard_block
    with pytest.raises(ValueError, match="enforced Gate"):
        PolicyGate().evaluate(report)


def test_hard_block_unconditionally_fails_even_with_permissive_threshold() -> None:
    report = ReportGenerator().generate(skill_result())
    gate = PolicyGate(high_risk_threshold=100)
    result = gate.evaluate(report)
    assert report.hard_block
    assert not result.passed
    assert result.exit_code == 1


def test_high_risk_threshold_fails_without_needing_a_hard_block() -> None:
    report = ReportGenerator().generate(skill_result())
    non_blocking = report.model_copy(
        update={
            "hard_block": False,
            "hard_block_reasons": (),
            "recommendation": "MANUAL_REVIEW",
            "overall_score": 70,
        }
    )
    result = PolicyGate(high_risk_threshold=60).evaluate(non_blocking)
    assert not result.passed
    assert result.recommendation == "MANUAL_REVIEW"


def test_manual_review_fails_enforced_gate_even_below_high_risk_threshold() -> None:
    report = ReportGenerator().generate(skill_result()).model_copy(
        update={
            "hard_block": False,
            "hard_block_reasons": (),
            "recommendation": "MANUAL_REVIEW",
            "overall_score": 47,
        }
    )

    result = PolicyGate(high_risk_threshold=60).evaluate(report)

    assert not result.passed
    assert result.exit_code == 1
    assert result.recommendation == "MANUAL_REVIEW"


def test_report_contains_added_removed_and_changed_tool_snapshot_differences() -> None:
    before_tool = read_only_tool(name="inspect")
    changed_tool = before_tool.model_copy(update={"description": "changed"})
    added_tool = read_only_tool(name="new_tool")
    before = ToolSnapshotSet(
        stage="before",
        captured_at=NOW,
        session_id="session-1",
        tools=(before_tool, read_only_tool(name="removed_tool")),
    )
    after = ToolSnapshotSet(
        stage="after",
        captured_at=NOW,
        session_id="session-2",
        tools=(changed_tool, added_tool),
    )
    result = skill_result()
    evidence = result.evidence.model_copy(update={"tool_snapshots": (before, after)})
    report = ReportGenerator().generate(result.model_copy(update={"evidence": evidence}))

    diff = report.tool_snapshot_diffs[0]
    assert diff.added_tools == ("new_tool",)
    assert diff.removed_tools == ("removed_tool",)
    assert diff.changed_tools == ("inspect",)
    sarif = ReportRenderer().render(report, ReportFormat.SARIF)
    markdown = ReportRenderer().render(report, ReportFormat.MARKDOWN)
    assert "toolSnapshotDiffs" in str(sarif)
    assert "before -> after" in str(markdown)


def test_report_includes_exact_accepted_risk_approval_and_expiry() -> None:
    clustered = cluster_result(
        make_skill_raw(
            severity=Severity.LOW,
            sink_type="AUDIT_LOG",
            auto_triggered=False,
        )
    )
    baseline = exact_baseline(clustered.active_findings[0], now=NOW).model_copy(
        update={
            "approver": "approver@example.test",
            "reason": "reviewed business requirement",
            "compensating_controls": ("isolated execution",),
        }
    )
    approval = BaselineApproval(
        baseline=baseline,
        approved_rule_version=baseline.rule_version,
        approved_target_hash=baseline.target_hash,
    )
    decision = SkillRiskGateService().decide(
        clustered,
        baseline_entries=(approval.baseline,),
        now=NOW,
    )
    result = StoredScanResult(
        task=running_skill_task(),
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=tuple(
                finding.taint_path
                for finding in clustered.active_findings
                if finding.taint_path is not None
            ),
        ),
        decision=decision,
        rule_bundle_version="rules-1.1.0",
    )

    report = ReportGenerator().generate(result, baselines=(approval,))

    assert report.finding_counts.raw == 1
    assert report.finding_counts.baseline_accepted == 1
    assert report.finding_counts.active == 0
    accepted = report.accepted_risks[0]
    assert accepted.approver == "approver@example.test"
    assert accepted.target_hash == report.target_hash
    assert accepted.expires_at == approval.baseline.expires_at


def test_mcp_report_and_policy_gate_preserve_connection_recommendation() -> None:
    from agentshield.agentguard.security_pipeline.common.enums import TargetType
    from agentshield.agentguard.security_pipeline.platform.models import QueueName, ScanTask, TaskBudget, TaskStatus

    clustered = mcp_cluster_result(make_mcp_raw(target_type=TargetType.MCP_SOURCE))
    decision = McpRiskGateService().decide(clustered, now=NOW)
    task = ScanTask(
        task_id="task_" + "2" * 24,
        target_type=TargetType.MCP_SOURCE,
        target_hash=MCP_TARGET_HASH,
        rule_version="mcp-rules-1.1.0",
        scoring_version=decision.scoring_config_version,
        status=TaskStatus.RUNNING,
        queue=QueueName.STATIC,
        operator="operator@example.test",
        input_reference="archive-ref://uploads/mcp.zip",
        budget=TaskBudget(),
        created_at=NOW,
        updated_at=NOW,
    )
    result = StoredScanResult(
        task=task,
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=tuple(
                finding.taint_path
                for finding in clustered.active_findings
                if finding.taint_path is not None
            ),
        ),
        decision=decision,
        rule_bundle_version="rules-1.1.0",
    )

    report = ReportGenerator().generate(result)
    gate = PolicyGate().evaluate(report)

    assert report.recommendation == decision.recommendation
    assert gate.recommendation == decision.recommendation
    assert report.risk_level in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def test_mcp_report_accepts_static_hard_block_finding_references() -> None:
    from agentshield.agentguard.security_pipeline.common.enums import TargetType
    from agentshield.agentguard.security_pipeline.platform.models import QueueName, TaskBudget, TaskStatus

    clustered = mcp_cluster_result(
        make_mcp_raw(
            target_type=TargetType.MCP_SOURCE,
            root_cause="unauthorized_persistence",
            sink_type="PERSISTENCE",
        )
    )
    decision = McpRiskGateService().decide(clustered, now=NOW)
    task = ScanTask(
        task_id="task_" + "3" * 24,
        target_type=TargetType.MCP_SOURCE,
        target_hash=MCP_TARGET_HASH,
        rule_version="mcp-rules-1.1.0",
        scoring_version=decision.scoring_config_version,
        status=TaskStatus.RUNNING,
        queue=QueueName.STATIC,
        operator="operator@example.test",
        input_reference="archive-ref://uploads/mcp-static.zip",
        budget=TaskBudget(),
        created_at=NOW,
        updated_at=NOW,
    )
    result = StoredScanResult(
        task=task,
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=tuple(
                finding.taint_path
                for finding in clustered.active_findings
                if finding.taint_path is not None
            ),
        ),
        decision=decision,
        rule_bundle_version="rules-1.1.0",
    )

    report = ReportGenerator().generate(result)

    assert report.hard_block
    assert report.hard_block_reasons[0].call_ids[0].startswith("static:")
