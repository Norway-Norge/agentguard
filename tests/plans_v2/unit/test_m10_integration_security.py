from __future__ import annotations

from datetime import timedelta

from agentshield.agentguard.security_pipeline.acceptance.end_to_end import (
    compare_reports,
    deterministic_report_digest,
)
from agentshield.agentguard.security_pipeline.acceptance.integration import (
    architecture_check,
    report_gate_check,
    traceability_check,
)
from agentshield.agentguard.security_pipeline.acceptance.reports import render_json, render_markdown
from agentshield.agentguard.security_pipeline.acceptance.security import (
    dynamic_template_check,
    queue_isolation_check,
)
from agentshield.agentguard.security_pipeline.governance.models import DynamicTemplate
from agentshield.agentguard.security_pipeline.platform.application import PolicyGate
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.tests.plans_v2.m08_helpers import bundle
from agentshield.agentguard.tests.plans_v2.m09_helpers import skill_result
from agentshield.agentguard.tests.plans_v2.m10_helpers import COMMIT_SHA, passing_acceptance


def test_architecture_report_gate_and_traceability_checks_pass() -> None:
    report = ReportGenerator().generate(skill_result())
    gate = PolicyGate().evaluate(report)
    assert architecture_check(evidence_id="evidence_architecture").passed
    assert report_gate_check(
        ((report, gate),),
        evidence_id="evidence_report_gate",
    ).passed
    assert traceability_check(
        (report,),
        evidence_id="evidence_traceability",
    ).passed


def test_report_gate_conflict_is_detected() -> None:
    report = ReportGenerator().generate(skill_result())
    gate = PolicyGate().evaluate(report).model_copy(update={"recommendation": "SAFE"})
    result = report_gate_check(
        ((report, gate),),
        evidence_id="evidence_report_gate",
    )
    assert not result.passed
    assert report.report_id in result.detail


def test_dynamic_templates_and_worker_isolation_are_release_gates() -> None:
    assert dynamic_template_check(
        bundle(),
        evidence_id="evidence_dynamic_templates",
    ).passed
    assert queue_isolation_check(evidence_id="evidence_queue_isolation").passed

    unsafe = DynamicTemplate.model_construct(
        template_id="unsafe",
        version="1.1.0",
        threat="command",
        isolated=False,
        uses_synthetic_canary=False,
        rollback_required=False,
        oracle="none",
        max_calls=11,
        timeout_seconds=1.0,
    )
    unsafe_bundle = bundle().model_copy(update={"dynamic_templates": (unsafe,)})
    result = dynamic_template_check(
        unsafe_bundle,
        evidence_id="evidence_dynamic_templates",
    )
    assert not result.passed


def test_semantic_report_digest_ignores_only_generated_identity_and_time() -> None:
    first = ReportGenerator().generate(skill_result())
    replay = first.model_copy(
        update={
            "report_id": "report_" + "e" * 24,
            "generated_at": first.generated_at + timedelta(minutes=1),
        }
    )
    assert deterministic_report_digest(first) == deterministic_report_digest(replay)
    run = compare_reports(
        first,
        replay,
        commit_sha=COMMIT_SHA,
        rule_bundle_version="1.1.0",
    )
    assert run.reproducible
    assert run.calculation_trace_complete

    changed = replay.model_copy(update={"recommendation": "SAFE"})
    changed_run = compare_reports(
        first,
        changed,
        commit_sha=COMMIT_SHA,
        rule_bundle_version="1.1.0",
    )
    assert not changed_run.reproducible


def test_acceptance_json_and_markdown_share_decision_metrics_and_evidence() -> None:
    report = passing_acceptance()
    json_report = render_json(report)
    markdown = render_markdown(report)
    assert report.decision.outcome.value in json_report
    assert report.decision.outcome.value in markdown
    for metric in report.metrics:
        assert metric.metric.value in json_report
        assert metric.metric.value in markdown
        assert metric.evidence_ids[0] in json_report
        assert metric.evidence_ids[0] in markdown
