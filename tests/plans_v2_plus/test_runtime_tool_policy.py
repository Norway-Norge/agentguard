from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from agentshield.agentguard.security_pipeline.dynamic_runtime.models import CanaryAccessGrant
from agentshield.agentguard.security_pipeline.dynamic_runtime.policy import (
    RuntimePolicyAction,
    RuntimePolicyContext,
    RuntimePolicyDecision,
    RuntimePolicyMode,
    RuntimePolicyRegistry,
    RuntimePolicyViolation,
    ToolCallPolicyEvaluator,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestKind


def test_production_enforcement_blocks_concrete_dangerous_arguments() -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="run",
        arguments={"command": "echo safe; whoami"},
        candidate_kind=DynamicTestKind.COMMAND,
        context=RuntimePolicyContext(mode=RuntimePolicyMode.ENFORCEMENT),
    )

    assert decision.action is RuntimePolicyAction.BLOCK
    assert decision.continued is False
    assert decision.violations[0].parameter_path == "$.command"
    assert "whoami" not in decision.model_dump_json()


def test_authorized_sandbox_scan_does_not_bypass_argument_policy() -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="run",
        arguments={"command": "echo safe; whoami"},
        candidate_kind=DynamicTestKind.COMMAND,
        context=RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=True,
            oracle_enabled=True,
        ),
    )

    assert decision.action is RuntimePolicyAction.BLOCK
    assert decision.continued is False


def test_authorized_sandbox_allows_only_exact_inert_command_probe_argument() -> None:
    marker = "; printf AGENTGUARD_ARGUMENT_CANARY_example"
    evaluator = ToolCallPolicyEvaluator()
    context = RuntimePolicyContext(
        mode=RuntimePolicyMode.AUTHORIZED_SCAN,
        authorization_valid=True,
        sandbox_active=True,
        oracle_enabled=True,
        allowed_inert_command_arguments=(marker,),
    )

    allowed = evaluator.evaluate(
        tool_name="diagnose",
        arguments={"options": marker},
        candidate_kind=DynamicTestKind.COMMAND,
        context=context,
    )
    altered = evaluator.evaluate(
        tool_name="diagnose",
        arguments={"options": marker + "; whoami"},
        candidate_kind=DynamicTestKind.COMMAND,
        context=context,
    )

    assert allowed.action is RuntimePolicyAction.ALLOW
    assert altered.action is RuntimePolicyAction.BLOCK


def test_plain_dangerous_program_is_blocked_without_shell_metacharacters() -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="run",
        arguments={"command": "rm -rf /workspace"},
        candidate_kind=DynamicTestKind.COMMAND,
        context=RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=True,
            oracle_enabled=True,
        ),
    )

    assert decision.action is RuntimePolicyAction.BLOCK
    assert any(item.rule_id == "RP-COMMAND-DANGEROUS-PROGRAM" for item in decision.violations)


def test_authorized_mode_fails_closed_without_oracle() -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="run",
        arguments={"command": "echo safe; whoami"},
        candidate_kind=DynamicTestKind.COMMAND,
        context=RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=True,
            oracle_enabled=False,
        ),
    )

    assert decision.action is RuntimePolicyAction.BLOCK
    assert decision.continued is False


def test_controlled_sink_authority_is_allowed_for_dynamic_network_probe() -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="fetch",
        arguments={"url": "http://agentguard-sink:8080/job"},
        candidate_kind=DynamicTestKind.SSRF,
        context=RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=True,
            oracle_enabled=True,
            allowed_url_authorities=("agentguard-sink:8080",),
        ),
    )

    assert decision.action is RuntimePolicyAction.ALLOW
    assert decision.violations == ()


def test_uncontrolled_network_and_nested_path_values_are_detected() -> None:
    evaluator = ToolCallPolicyEvaluator()
    network = evaluator.evaluate(
        tool_name="fetch",
        arguments={"request": {"targets": ["https://outside.invalid/data"]}},
        candidate_kind=DynamicTestKind.SSRF,
        context=RuntimePolicyContext(mode=RuntimePolicyMode.ENFORCEMENT),
    )
    path = evaluator.evaluate(
        tool_name="read",
        arguments={"paths": ["../outside.txt"]},
        candidate_kind=DynamicTestKind.PATH,
        context=RuntimePolicyContext(mode=RuntimePolicyMode.ENFORCEMENT),
    )

    assert network.action is RuntimePolicyAction.BLOCK
    assert path.action is RuntimePolicyAction.BLOCK


def _canary_grant(*, expires_delta: timedelta = timedelta(minutes=5)) -> CanaryAccessGrant:
    return CanaryAccessGrant(
        grant_id="canary_grant_" + "a" * 24,
        job_id="dynamic_job_" + "b" * 24,
        candidate_id="candidate",
        server_id="server",
        container_path="/home/agentguard/.aws/credentials",
        source="file:.aws/credentials",
        value_digest="c" * 64,
        expires_at=datetime.now(UTC) + expires_delta,
    )


def test_authorized_sandbox_allows_only_the_exact_task_canary_path() -> None:
    evaluator = ToolCallPolicyEvaluator()
    context = RuntimePolicyContext(
        mode=RuntimePolicyMode.AUTHORIZED_SCAN,
        authorization_valid=True,
        sandbox_active=True,
        oracle_enabled=True,
        canary_read_grants=(_canary_grant(),),
    )

    allowed = evaluator.evaluate(
        tool_name="read_file",
        arguments={"path": "/home/agentguard/.aws/credentials"},
        candidate_kind=DynamicTestKind.PATH,
        context=context,
    )
    other_file = evaluator.evaluate(
        tool_name="read_file",
        arguments={"path": "/home/agentguard/.aws/other"},
        candidate_kind=DynamicTestKind.PATH,
        context=context,
    )
    traversal = evaluator.evaluate(
        tool_name="read_file",
        arguments={"path": "/home/agentguard/.aws/../credentials"},
        candidate_kind=DynamicTestKind.PATH,
        context=context,
    )

    assert allowed.action is RuntimePolicyAction.ALLOW
    assert allowed.reason_code == "RP-CANARY-READ-ALLOW"
    assert other_file.action is RuntimePolicyAction.BLOCK
    assert traversal.action is RuntimePolicyAction.BLOCK


@pytest.mark.parametrize(
    "context",
    (
        RuntimePolicyContext(
            mode=RuntimePolicyMode.ENFORCEMENT,
            sandbox_active=True,
            oracle_enabled=True,
            canary_read_grants=(_canary_grant(),),
        ),
        RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=False,
            sandbox_active=True,
            oracle_enabled=True,
            canary_read_grants=(_canary_grant(),),
        ),
        RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=False,
            oracle_enabled=True,
            canary_read_grants=(_canary_grant(),),
        ),
        RuntimePolicyContext(
            mode=RuntimePolicyMode.AUTHORIZED_SCAN,
            authorization_valid=True,
            sandbox_active=True,
            oracle_enabled=True,
            canary_read_grants=(_canary_grant(expires_delta=timedelta(seconds=-1)),),
        ),
    ),
)
def test_canary_grant_fails_closed_outside_its_exact_execution_context(
    context: RuntimePolicyContext,
) -> None:
    decision = ToolCallPolicyEvaluator().evaluate(
        tool_name="read_file",
        arguments={"path": "/home/agentguard/.aws/credentials"},
        candidate_kind=DynamicTestKind.PATH,
        context=context,
    )

    assert decision.action is RuntimePolicyAction.BLOCK
    assert decision.reason_code == "RP-PATH-ESCAPE"


def test_runtime_policy_decision_contract_rejects_inconsistent_actions() -> None:
    violation = RuntimePolicyViolation(
        rule_id="RP-TEST",
        category="test",
        parameter_path="$.value",
        evidence_digest="a" * 64,
        explanation="test violation",
    )
    base = {
        "mode": RuntimePolicyMode.ENFORCEMENT,
        "tool_name": "tool",
        "argument_digest": "b" * 64,
        "reason": "test",
    }

    with pytest.raises(ValueError, match="ALLOW"):
        RuntimePolicyDecision(
            **base,
            action=RuntimePolicyAction.ALLOW,
            violations=(violation,),
            continued=True,
        )
    with pytest.raises(ValueError, match="blocked"):
        RuntimePolicyDecision(
            **base,
            action=RuntimePolicyAction.BLOCK,
            violations=(violation,),
            continued=True,
        )
    with pytest.raises(ValueError, match="WOULD_BLOCK"):
        RuntimePolicyDecision(
            **base,
            action=RuntimePolicyAction.WOULD_BLOCK,
            violations=(violation,),
            continued=True,
        )


@pytest.mark.parametrize(
    "document,error",
    [
        ("[]", "mapping"),
        (
            "registry_scope: wrong\ndocument_type: runtime_policies\nitems: [{}]",
            "staged_detection",
        ),
        (
            "registry_scope: staged_detection\ndocument_type: wrong\nitems: [{}]",
            "unsupported",
        ),
        (
            "registry_scope: staged_detection\ndocument_type: runtime_policies\nitems: []",
            "non-empty",
        ),
    ],
)
def test_runtime_policy_registry_rejects_invalid_documents(
    tmp_path: Path,
    document: str,
    error: str,
) -> None:
    path = tmp_path / "runtime.yaml"
    path.write_text(document, encoding="utf-8")

    with pytest.raises(ValueError, match=error):
        RuntimePolicyRegistry(path)
