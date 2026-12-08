from __future__ import annotations

from datetime import timedelta

import pytest
from pydantic import ValidationError

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.platform.models import (
    BaselineApproval,
    BlockReference,
    PolicyGateResult,
    QueueName,
    ScanTask,
    TaskBudget,
    TaskStatus,
    TraceCoverage,
)
from agentshield.agentguard.tests.plans_v2.m09_helpers import NOW, baseline_approval, running_skill_task


def test_task_status_contract_contains_all_six_required_states() -> None:
    assert {item.value for item in TaskStatus} == {
        "waiting",
        "running",
        "completed",
        "failed",
        "budget_terminated",
        "policy_blocked",
    }


def test_remote_task_requires_dynamic_queue_and_authorization_reference() -> None:
    payload = {
        **running_skill_task().model_dump(),
        "target_type": TargetType.MCP_REMOTE,
        "queue": QueueName.DYNAMIC,
        "input_reference": None,
        "target_url": "https://mcp.example.test/mcp",
        "transport": "streamable-http",
        "threat_profile": "default",
    }
    with pytest.raises(ValidationError, match="authorization"):
        ScanTask(**payload)


def test_static_task_rejects_dynamic_authorization_reference() -> None:
    with pytest.raises(ValidationError, match="static task"):
        ScanTask(
            **{
                **running_skill_task().model_dump(),
                "authorization_id": "auth-1",
            }
        )


def test_terminal_error_state_requires_code_and_reason() -> None:
    with pytest.raises(ValidationError, match="code and reason"):
        ScanTask(
            **{
                **running_skill_task().model_dump(),
                "status": TaskStatus.FAILED,
            }
        )


def test_trace_coverage_must_be_exactly_complete() -> None:
    with pytest.raises(ValidationError, match="100%"):
        TraceCoverage(expected_trace_ids=("a", "b"), included_trace_ids=("a",))
    assert TraceCoverage(
        expected_trace_ids=("a", "b"),
        included_trace_ids=("a", "b"),
    )


def test_baseline_approval_is_bound_to_exact_target_and_rule_version() -> None:
    approval = baseline_approval()
    with pytest.raises(ValidationError, match="target hash"):
        BaselineApproval(
            baseline=approval.baseline,
            approved_rule_version=approval.approved_rule_version,
            approved_target_hash="f" * 64,
        )
    with pytest.raises(ValidationError, match="rule version"):
        BaselineApproval(
            baseline=approval.baseline,
            approved_rule_version="different",
            approved_target_hash=approval.approved_target_hash,
        )


def test_block_reference_requires_finding_or_call_location() -> None:
    with pytest.raises(ValidationError, match="locate"):
        BlockReference(code="HB", explanation="blocked")


def test_hard_block_gate_can_never_pass() -> None:
    reason = BlockReference(
        code="HB-01",
        explanation="confirmed",
        finding_ids=("finding-1",),
    )
    with pytest.raises(ValidationError, match="unconditionally"):
        PolicyGateResult(
            task_id="task_" + "1" * 24,
            target_hash="4" * 64,
            recommendation="SAFE",
            passed=True,
            exit_code=0,
            hard_block=True,
            reasons=(reason,),
            evaluated_at=NOW,
        )


def test_strict_platform_contract_rejects_unknown_fields() -> None:
    with pytest.raises(ValidationError, match="Extra inputs"):
        TaskBudget(max_seconds=10, unexpected=True)


def test_baseline_expiry_remains_after_approval_time() -> None:
    approval = baseline_approval()
    assert approval.baseline.expires_at > approval.baseline.approved_at
    assert approval.baseline.expires_at > NOW + timedelta(days=1)
