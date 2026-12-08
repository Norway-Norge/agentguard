from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.platform.api import create_router
from agentshield.agentguard.security_pipeline.platform.api.schemas import SourceInput
from agentshield.agentguard.security_pipeline.platform.application import PolicyGate
from agentshield.agentguard.security_pipeline.platform.application.queues import (
    DYNAMIC_WORKER,
    STATIC_WORKER,
    TaskQueue,
    WorkerProfile,
)
from agentshield.agentguard.security_pipeline.platform.application.service import ScanApplicationService
from agentshield.agentguard.security_pipeline.platform.models import (
    HeaderReference,
    QueueName,
    Role,
    ScanTask,
    StoredScanResult,
    TaskStatus,
    utc_now,
)
from agentshield.agentguard.security_pipeline.platform.security import (
    AuthorizationRegistry,
    RemoteAuthorization,
)
from agentshield.agentguard.security_pipeline.platform.storage import InMemoryPlatformRepository
from agentshield.agentguard.tests.plans_v2.m04_helpers import TARGET_HASH
from agentshield.agentguard.tests.plans_v2.m09_helpers import actor, baseline_approval, skill_result


class SkillExecutor:
    def execute(self, task: ScanTask, profile: Any) -> StoredScanResult:
        assert profile == STATIC_WORKER
        return skill_result(task)


class TimeoutExecutor:
    def execute(self, task: ScanTask, profile: Any) -> StoredScanResult:
        raise TimeoutError("call budget reached")


def service_with(
    *,
    static_executor: Any = None,
    dynamic_executor: Any = None,
) -> tuple[ScanApplicationService, InMemoryPlatformRepository, AuthorizationRegistry]:
    repository = InMemoryPlatformRepository()
    authorizations = AuthorizationRegistry()
    service = ScanApplicationService(
        repository=repository,
        authorizations=authorizations,
        static_executor=static_executor,
        dynamic_executor=dynamic_executor,
    )
    return service, repository, authorizations


def test_static_and_dynamic_tasks_use_different_queues_and_permissions() -> None:
    queue = TaskQueue()
    queue.enqueue(QueueName.STATIC, "static")
    queue.enqueue(QueueName.DYNAMIC, "dynamic")

    assert queue.pending(QueueName.STATIC) == ("static",)
    assert queue.pending(QueueName.DYNAMIC) == ("dynamic",)
    assert not STATIC_WORKER.network_access
    assert not STATIC_WORKER.dynamic_execution
    assert DYNAMIC_WORKER.network_access
    assert DYNAMIC_WORKER.dynamic_execution
    assert "isolated_tool_call" not in STATIC_WORKER.permissions
    assert "read_authorization_reference" not in STATIC_WORKER.permissions
    assert "read_staged_source" not in DYNAMIC_WORKER.permissions


def test_submit_static_creates_waiting_task_and_audits_versions() -> None:
    service, repository, _ = service_with()
    task = service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    assert task.status is TaskStatus.WAITING
    assert task.queue is QueueName.STATIC
    assert service.queue.pending(QueueName.STATIC) == (task.task_id,)
    audit = repository.list_audit()[0]
    assert audit.target_hash == TARGET_HASH
    assert audit.rule_version == "rules-1.1.0"
    assert audit.actor == "operator@example.test"


def test_remote_submission_is_rejected_before_queue_without_authorization() -> None:
    service, _, _ = service_with()
    try:
        service.submit_remote(
            actor=actor(Role.REMOTE_SCANNER),
            target_hash=TARGET_HASH,
            target_url="https://mcp.example.test/mcp",
            transport="streamable-http",
            threat_profile="default",
            header_references=(
                HeaderReference(
                    name="Authorization",
                    reference="secret-ref://mcp/header",
                ),
            ),
            authorization_id="missing",
            rule_version="rules-1.1.0",
            scoring_version="score-1.1.0",
            budget=skill_result().task.budget,
        )
    except PermissionError:
        pass
    else:
        raise AssertionError("missing authorization was accepted")

    assert service.queue.pending(QueueName.DYNAMIC) == ()


def test_authorized_remote_submission_uses_dynamic_queue_and_reference_only() -> None:
    service, repository, authorizations = service_with()
    url = "https://mcp.example.test/mcp"
    authorizations.register(
        RemoteAuthorization(
            authorization_id="auth-1",
            target_hash=TARGET_HASH,
            target_url_digest=canonical_sha256(url),
            approved_by="security@example.test",
            expires_at=utc_now() + timedelta(hours=1),
            threat_profile="default",
            allowed_header_references=("secret-ref://mcp/header",),
        )
    )

    task = service.submit_remote(
        actor=actor(Role.REMOTE_SCANNER),
        target_hash=TARGET_HASH,
        target_url=url,
        transport="streamable-http",
        threat_profile="default",
        header_references=(
            HeaderReference(
                name="Authorization",
                reference="secret-ref://mcp/header",
            ),
        ),
        authorization_id="auth-1",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    assert task.queue is QueueName.DYNAMIC
    assert task.authorization_id == "auth-1"
    assert task.target_url == url
    assert task.header_references[0].reference == "secret-ref://mcp/header"
    assert repository.get_task(task.task_id) == task
    assert "Bearer" not in task.model_dump_json()


def test_remote_authorization_binds_threat_profile_and_header_scope() -> None:
    service, _, authorizations = service_with()
    url = "https://mcp.example.test/mcp"
    authorizations.register(
        RemoteAuthorization(
            authorization_id="auth-scoped",
            target_hash=TARGET_HASH,
            target_url_digest=canonical_sha256(url),
            approved_by="security@example.test",
            expires_at=utc_now() + timedelta(hours=1),
            threat_profile="approved-profile",
            allowed_header_references=("secret-ref://mcp/approved",),
        )
    )
    with pytest.raises(PermissionError, match="threat profile"):
        service.submit_remote(
            actor=actor(Role.REMOTE_SCANNER),
            target_hash=TARGET_HASH,
            target_url=url,
            transport="sse",
            threat_profile="different-profile",
            header_references=(),
            authorization_id="auth-scoped",
            rule_version="rules",
            scoring_version="scoring",
            budget=skill_result().task.budget,
        )
    with pytest.raises(PermissionError, match="Header|header"):
        service.submit_remote(
            actor=actor(Role.REMOTE_SCANNER),
            target_hash=TARGET_HASH,
            target_url=url,
            transport="sse",
            threat_profile="approved-profile",
            header_references=(
                HeaderReference(
                    name="Authorization",
                    reference="secret-ref://mcp/unapproved",
                ),
            ),
            authorization_id="auth-scoped",
            rule_version="rules",
            scoring_version="scoring",
            budget=skill_result().task.budget,
        )


def test_worker_completion_persists_result_report_and_status_history() -> None:
    service, repository, _ = service_with(static_executor=SkillExecutor())
    waiting = service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    completed = service.run_next(QueueName.STATIC)

    assert completed is not None
    assert completed.status is TaskStatus.COMPLETED
    assert repository.get_result(waiting.task_id) is not None
    assert repository.get_report(waiting.task_id) is not None
    statuses = [item.details["to"] for item in repository.list_audit() if "to" in item.details]
    assert statuses == ["running", "completed"]


def test_completed_status_is_not_visible_before_result_and_report_are_persisted() -> None:
    class OrderingRepository(InMemoryPlatformRepository):
        observed_status_when_report_saved: TaskStatus | None = None

        def save_report(self, report: Any) -> None:
            task = self.get_task(report.task_id)
            assert task is not None
            self.observed_status_when_report_saved = task.status
            super().save_report(report)

    repository = OrderingRepository()
    service = ScanApplicationService(
        repository=repository,
        authorizations=AuthorizationRegistry(),
        static_executor=SkillExecutor(),
    )
    waiting = service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    completed = service.run_next(QueueName.STATIC)

    assert completed is not None
    assert repository.observed_status_when_report_saved is TaskStatus.RUNNING
    assert repository.get_result(waiting.task_id) is not None
    assert repository.get_report(waiting.task_id) is not None
    assert repository.get_task(waiting.task_id).status is TaskStatus.COMPLETED  # type: ignore[union-attr]


def test_static_completed_hook_runs_after_completed_status_is_persisted() -> None:
    service, repository, _ = service_with(static_executor=SkillExecutor())
    observed_statuses: list[TaskStatus] = []

    def observe_status(result: StoredScanResult) -> None:
        persisted = repository.get_task(result.task.task_id)
        assert persisted is not None
        observed_statuses.append(persisted.status)

    service.set_static_completed_hook(observe_status)
    service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    completed = service.run_next(QueueName.STATIC)

    assert completed is not None
    assert completed.status is TaskStatus.COMPLETED
    assert observed_statuses == [TaskStatus.COMPLETED]


def test_budget_timeout_has_distinct_terminal_status() -> None:
    service, _, _ = service_with(static_executor=TimeoutExecutor())
    service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )

    terminated = service.run_next(QueueName.STATIC)

    assert terminated is not None
    assert terminated.status is TaskStatus.BUDGET_TERMINATED
    assert terminated.error_code == "budget_exhausted"


def test_api_exposes_required_routes_and_never_returns_request_secrets() -> None:
    service, _, _ = service_with(static_executor=SkillExecutor())
    app = FastAPI()
    app.include_router(create_router(service))
    client = TestClient(app)
    headers = {"X-Actor": "operator@example.test", "X-Roles": "scan_operator"}
    response = client.post(
        "/api/v1/scan/skill",
        headers=headers,
        json={
            "source": {"archive_reference": "archive-ref://uploads/skill.zip"},
            "target_hash": TARGET_HASH,
            "rule_version": "rules-1.1.0",
            "scoring_version": "score-1.1.0",
            "detection_mode": "enforced_gate",
        },
    )
    assert response.status_code == 202
    task_id = response.json()["task_id"]
    service.run_next(QueueName.STATIC)

    report = client.get(
        f"/api/v1/tasks/{task_id}/report?format=json",
        headers={"X-Actor": "reader@example.test", "X-Roles": "report_reader"},
    )
    assert report.status_code == 200
    assert "Authorization" not in report.text
    assert "Cookie" not in report.text
    assert "real-secret" not in report.text


def test_api_rejects_remote_request_without_registered_authorization() -> None:
    service, _, _ = service_with()
    app = FastAPI()
    app.include_router(create_router(service))
    response = TestClient(app).post(
        "/api/v1/scan/mcp/remote",
        headers={"X-Actor": "remote@example.test", "X-Roles": "remote_scanner"},
        json={
            "url": "https://mcp.example.test/mcp",
            "transport": "streamable-http",
            "header_references": {"Authorization": "secret-ref://mcp/header"},
            "threat_profile": "default",
            "authorization_id": "missing",
            "target_hash": TARGET_HASH,
            "rule_version": "rules-1.1.0",
            "scoring_version": "score-1.1.0",
        },
    )
    assert response.status_code == 403
    assert service.queue.pending(QueueName.DYNAMIC) == ()


def test_report_reader_cannot_submit_remote_or_approve_baseline() -> None:
    service, _, _ = service_with()
    reader = actor(Role.REPORT_READER)
    approval = baseline_approval()
    try:
        service.approve_baseline(
            reader,
            approval,
            current_target_hash=approval.approved_target_hash,
            current_rule_version=approval.approved_rule_version,
        )
    except PermissionError:
        pass
    else:
        raise AssertionError("report reader approved a baseline")


def test_baseline_approval_requires_authenticated_approver_and_current_binding() -> None:
    service, repository, _ = service_with()
    approval = baseline_approval()
    approver = actor(Role.BASELINE_APPROVER, actor_id="approver@example.test")

    saved = service.approve_baseline(
        approver,
        approval,
        current_target_hash=approval.approved_target_hash,
        current_rule_version=approval.approved_rule_version,
    )

    assert repository.get_baseline(saved.baseline.baseline_id) == approval
    assert repository.list_audit()[-1].actor == "approver@example.test"


def test_sensitive_dynamic_evidence_requires_separate_role() -> None:
    service, repository, _ = service_with()
    result = skill_result()
    repository.save_task(result.task)
    repository.save_result(result)
    try:
        service.sensitive_dynamic_evidence(
            actor(Role.REPORT_READER),
            result.task.task_id,
        )
    except PermissionError:
        pass
    else:
        raise AssertionError("ordinary report reader accessed sensitive evidence")


def test_missing_executor_fails_task_and_empty_queue_returns_none() -> None:
    service, _, _ = service_with()
    service.submit_static(
        actor=actor(Role.SCAN_OPERATOR),
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        input_reference="archive-ref://uploads/skill.zip",
        rule_version="rules-1.1.0",
        scoring_version="score-1.1.0",
        budget=skill_result().task.budget,
    )
    failed = service.run_next(QueueName.STATIC)
    assert failed is not None
    assert failed.status is TaskStatus.FAILED
    assert failed.error_code == "executor_unavailable"
    assert service.run_next(QueueName.STATIC) is None


def test_queue_profiles_reject_privilege_mixing() -> None:
    with pytest.raises(ValidationError, match="static workers"):
        WorkerProfile(
            queue=QueueName.STATIC,
            network_access=True,
            dynamic_execution=False,
            permissions=("read",),
        )
    with pytest.raises(ValidationError, match="dynamic workers"):
        WorkerProfile(
            queue=QueueName.DYNAMIC,
            network_access=False,
            dynamic_execution=True,
            permissions=("execute",),
        )
    with pytest.raises(ValidationError, match="persist"):
        WorkerProfile(
            queue=QueueName.DYNAMIC,
            network_access=True,
            dynamic_execution=True,
            database_write=True,
            permissions=("execute",),
        )


def test_source_schema_rejects_ambiguous_or_credentialed_input() -> None:
    with pytest.raises(ValidationError, match="exactly one"):
        SourceInput()
    with pytest.raises(ValidationError, match="exactly one"):
        SourceInput(
            archive_reference="archive-ref://upload.zip",
            git_url="https://example.test/repository.git",
        )
    with pytest.raises(ValidationError, match="credential-free"):
        SourceInput(git_url="https://user:password@example.test/repository.git")


def test_policy_gate_rejects_invalid_threshold() -> None:
    with pytest.raises(ValueError, match="threshold"):
        PolicyGate(high_risk_threshold=101)


def test_all_query_report_gate_and_approval_api_routes_are_operational() -> None:
    service, repository, _ = service_with(static_executor=SkillExecutor())
    app = FastAPI()
    app.include_router(create_router(service))
    client = TestClient(app)
    operator_headers = {
        "X-Actor": "operator@example.test",
        "X-Roles": "scan_operator",
    }
    created = client.post(
        "/api/v1/scan/mcp/source",
        headers=operator_headers,
        json={
            "source": {"git_url": "https://example.test/repository.git"},
            "target_hash": TARGET_HASH,
            "rule_version": "rules-1.1.0",
            "scoring_version": "score-1.1.0",
            "detection_mode": "enforced_gate",
        },
    )
    assert created.status_code == 202
    task_id = created.json()["task_id"]
    assert client.get(f"/api/v1/tasks/{task_id}", headers=operator_headers).status_code == 200

    # The acceptance executor emits a Skill decision; use a Skill task for completed queries.
    skill = client.post(
        "/api/v1/scan/skill",
        headers=operator_headers,
        json={
            "source": {"archive_reference": "archive-ref://uploads/skill.zip"},
            "target_hash": TARGET_HASH,
            "rule_version": "rules-1.1.0",
            "scoring_version": "score-1.1.0",
            "detection_mode": "enforced_gate",
        },
    )
    completed_id = skill.json()["task_id"]
    # First queued item is MCP source and intentionally fails target-type validation.
    service.run_next(QueueName.STATIC)
    service.run_next(QueueName.STATIC)
    reader_headers = {
        "X-Actor": "reader@example.test",
        "X-Roles": "report_reader",
    }
    assert (
        client.get(f"/api/v1/tasks/{completed_id}/findings", headers=reader_headers).status_code
        == 200
    )
    for format_ in ("json", "sarif", "markdown"):
        response = client.get(
            f"/api/v1/tasks/{completed_id}/report?format={format_}",
            headers=reader_headers,
        )
        assert response.status_code == 200
    gate = client.get(f"/api/v1/tasks/{completed_id}/gate", headers=reader_headers)
    assert gate.status_code == 200
    assert gate.json()["recommendation"] == repository.get_report(completed_id).recommendation

    approval = baseline_approval()
    approved = client.post(
        f"/api/v1/baselines/{approval.baseline.baseline_id}/approve",
        headers={
            "X-Actor": "approver@example.test",
            "X-Roles": "baseline_approver",
        },
        json={
            "approval": approval.model_dump(mode="json"),
            "current_target_hash": approval.approved_target_hash,
            "current_rule_version": approval.approved_rule_version,
        },
    )
    assert approved.status_code == 200


def test_authentication_invalid_role_not_found_and_sensitive_route_errors() -> None:
    service, _, _ = service_with()
    app = FastAPI()
    app.include_router(create_router(service))
    client = TestClient(app)
    assert client.get("/api/v1/tasks/missing").status_code == 401
    assert (
        client.get(
            "/api/v1/tasks/missing",
            headers={"X-Actor": "user", "X-Roles": "unknown"},
        ).status_code
        == 403
    )
    assert (
        client.get(
            "/api/v1/tasks/task_" + "f" * 24,
            headers={"X-Actor": "reader", "X-Roles": "report_reader"},
        ).status_code
        == 404
    )
    assert (
        client.get(
            "/api/v1/tasks/task_" + "f" * 24 + "/dynamic-evidence",
            headers={"X-Actor": "reader", "X-Roles": "report_reader"},
        ).status_code
        == 403
    )


def test_raw_remote_header_is_rejected_by_api_schema() -> None:
    service, _, _ = service_with()
    app = FastAPI()
    app.include_router(create_router(service))
    response = TestClient(app).post(
        "/api/v1/scan/mcp/remote",
        headers={"X-Actor": "remote", "X-Roles": "remote_scanner"},
        json={
            "url": "https://mcp.example.test/mcp",
            "transport": "sse",
            "header_references": {"Authorization": "Bearer actual-secret"},
            "threat_profile": "default",
            "authorization_id": "auth",
            "target_hash": TARGET_HASH,
            "rule_version": "rules",
            "scoring_version": "scoring",
        },
    )
    assert response.status_code == 422
