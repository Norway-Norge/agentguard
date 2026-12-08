from __future__ import annotations

import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from agentshield.agentguard.security_pipeline.platform.models import AuditAction
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.security_pipeline.platform.security import (
    RetentionPolicy,
    build_audit_event,
    contains_plaintext_secret,
    redact_payload,
    sanitize_finding,
    verify_audit_chain,
)
from agentshield.agentguard.security_pipeline.platform.storage import (
    InMemoryPlatformRepository,
    SQLitePlatformRepository,
)
from agentshield.agentguard.tests.plans_v2.m09_helpers import baseline_approval, running_skill_task, skill_result


def test_in_memory_repository_round_trips_finding_taint_and_trace_losslessly() -> None:
    repository = InMemoryPlatformRepository()
    task = running_skill_task()
    result = skill_result(task)
    repository.save_task(task)
    repository.save_result(result)

    restored = repository.get_result(task.task_id)

    assert restored == result
    assert restored is not None
    assert restored.evidence.findings[0].taint_path == result.evidence.findings[0].taint_path
    assert (
        restored.evidence.findings[0].taint_path.steps
        == result.evidence.findings[0].taint_path.steps
    )
    assert restored.decision.calculation_trace == result.decision.calculation_trace


def test_sqlite_repository_round_trips_all_contracts_losslessly(tmp_path: Path) -> None:
    repository = SQLitePlatformRepository(tmp_path / "m09.db")
    task = running_skill_task()
    result = skill_result(task)
    repository.save_task(task)
    repository.save_result(result)

    assert repository.get_task(task.task_id) == task
    assert repository.get_result(task.task_id) == result
    repository.close()


def test_sqlite_round_trips_report_baseline_and_hash_chained_audit(
    tmp_path: Path,
) -> None:
    repository = SQLitePlatformRepository(tmp_path / "m09.db")
    result = skill_result()
    report = ReportGenerator().generate(result)
    approval = baseline_approval()
    first = build_audit_event(
        action=AuditAction.TASK_CREATED,
        actor="operator",
        previous_hash=None,
    )
    second = build_audit_event(
        action=AuditAction.STATUS_CHANGED,
        actor="worker",
        previous_hash=first.event_hash,
    )
    repository.save_task(result.task)
    repository.save_report(report)
    repository.save_baseline(approval)
    repository.append_audit(first)
    repository.append_audit(second)

    assert repository.get_report(result.task.task_id) == report
    assert repository.get_baseline(approval.baseline.baseline_id) == approval
    assert repository.list_audit() == (first, second)
    assert verify_audit_chain(repository.list_audit())
    repository.close()


def test_sqlite_migration_creates_required_tables(tmp_path: Path) -> None:
    path = tmp_path / "m09.db"
    repository = SQLitePlatformRepository(path)
    repository.close()
    connection = sqlite3.connect(path)
    names = {
        row[0]
        for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()
    }
    connection.close()
    assert {"tasks", "scan_results", "reports", "baselines", "audit_events"} <= names


def test_redaction_removes_secret_values_but_keeps_auditable_references() -> None:
    raw = {
        "Authorization": "Bearer real-secret",
        "Cookie": "session=real",
        "api_key": "real-key",
        "authorization_id": "auth-123",
        "credential_reference": "vault://item",
        "nested": [{"password": "real-password"}],
    }
    redacted = redact_payload(raw)

    assert not contains_plaintext_secret(redacted)
    assert isinstance(redacted, dict)
    assert str(redacted["Authorization"]).startswith("[REDACTED:sha256:")
    assert redacted["authorization_id"] == "auth-123"
    assert redacted["credential_reference"] == "vault://item"
    assert "real-secret" not in json.dumps(redacted)


def test_plaintext_secret_detector_recurses_through_lists() -> None:
    assert contains_plaintext_secret({"nested": [{"client_secret": "plain"}]})
    assert not contains_plaintext_secret(
        {"nested": [{"client_secret": "[REDACTED:sha256:0123456789abcdef]"}]}
    )


def test_audit_records_form_a_contiguous_hash_chain() -> None:
    repository = InMemoryPlatformRepository()
    first = build_audit_event(
        action=AuditAction.TASK_CREATED,
        actor="operator",
        previous_hash=None,
        details={"status": "waiting"},
    )
    second = build_audit_event(
        action=AuditAction.STATUS_CHANGED,
        actor="worker",
        previous_hash=first.event_hash,
        details={"status": "running"},
    )

    repository.append_audit(first)
    repository.append_audit(second)

    assert repository.list_audit()[1].previous_hash == first.event_hash
    assert verify_audit_chain(repository.list_audit())


@pytest.mark.parametrize("repository_kind", ["memory", "sqlite"])
def test_atomic_audit_append_serializes_concurrent_writers(
    repository_kind: str,
    tmp_path: Path,
) -> None:
    repository = (
        InMemoryPlatformRepository()
        if repository_kind == "memory"
        else SQLitePlatformRepository(tmp_path / "concurrent-audit.db")
    )

    def append(index: int) -> None:
        repository.append_audit_atomic(
            lambda previous_hash: build_audit_event(
                action=AuditAction.REPORT_READ,
                actor=f"reader-{index}",
                previous_hash=previous_hash,
            )
        )

    with ThreadPoolExecutor(max_workers=8) as executor:
        tuple(executor.map(append, range(32)))

    events = repository.list_audit()
    assert len(events) == 32
    assert verify_audit_chain(events)
    if isinstance(repository, SQLitePlatformRepository):
        repository.close()


def test_audit_repository_rejects_a_broken_hash_chain() -> None:
    repository = InMemoryPlatformRepository()
    event = build_audit_event(
        action=AuditAction.TASK_CREATED,
        actor="operator",
        previous_hash="f" * 64,
    )
    with pytest.raises(ValueError, match="first audit"):
        repository.append_audit(event)


def test_audit_repository_rejects_content_with_forged_event_hash() -> None:
    repository = InMemoryPlatformRepository()
    event = build_audit_event(
        action=AuditAction.TASK_CREATED,
        actor="operator",
        previous_hash=None,
    ).model_copy(update={"actor": "tampered"})
    with pytest.raises(ValueError, match="does not match"):
        repository.append_audit(event)


def test_report_finding_sanitizer_redacts_excerpt_and_payload_secret() -> None:
    finding = skill_result().evidence.findings[0]
    evidence = finding.evidence[0].model_copy(
        update={
            "raw_excerpt": "Authorization: Bearer-real-value",
            "raw_payload": {
                **finding.evidence[0].raw_payload,
                "Cookie": "session-real",
            },
        }
    )
    unsafe = finding.model_copy(update={"evidence": (evidence,)})

    safe = sanitize_finding(unsafe)

    assert "Bearer-real-value" not in safe.evidence[0].raw_excerpt
    assert "session-real" not in safe.evidence[0].model_dump_json()


def test_retention_policy_uses_shorter_dynamic_evidence_window() -> None:
    policy = RetentionPolicy()
    assert policy.duration_for("dynamic_evidence") < policy.duration_for("report")
    assert policy.redact_before_persist


def test_sqlite_rejects_scan_result_without_its_task(tmp_path: Path) -> None:
    repository = SQLitePlatformRepository(tmp_path / "m09.db")
    with pytest.raises(sqlite3.IntegrityError):
        repository.save_result(skill_result())
    repository.close()
