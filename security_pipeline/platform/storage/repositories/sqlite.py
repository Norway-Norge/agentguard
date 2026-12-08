"""SQLite adapter for lossless M09 contract persistence."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Callable
from importlib.resources import files
from pathlib import Path
from threading import RLock
from typing import TypeVar

from pydantic import BaseModel

from agentshield.agentguard.security_pipeline.platform.models import (
    AuditEvent,
    BaselineApproval,
    ScanReport,
    ScanTask,
    StoredScanResult,
)
from agentshield.agentguard.security_pipeline.platform.security import (
    audit_event_digest,
    contains_plaintext_secret,
    redact_payload,
)

ModelT = TypeVar("ModelT", bound=BaseModel)


class SQLitePlatformRepository:
    def __init__(self, path: Path) -> None:
        self._connection = sqlite3.connect(path, check_same_thread=False)
        self._connection.row_factory = sqlite3.Row
        self._lock = RLock()
        migration = (
            files("agentshield.agentguard.security_pipeline.platform.storage.migrations")
            .joinpath("001_initial.sql")
            .read_text(encoding="utf-8")
        )
        with self._connection:
            self._connection.executescript(migration)

    def close(self) -> None:
        self._connection.close()

    @staticmethod
    def _serialize(model: BaseModel) -> str:
        payload = redact_payload(model.model_dump(mode="json"))
        if contains_plaintext_secret(payload):
            raise ValueError("plaintext secret cannot be persisted")
        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True)

    def _upsert(self, table: str, key: str, value: str, payload: str) -> None:
        allowed = {
            "tasks": "task_id",
            "scan_results": "task_id",
            "reports": "task_id",
            "baselines": "baseline_id",
        }
        if allowed.get(table) != key:
            raise ValueError("unsupported repository table")
        with self._lock, self._connection:
            self._connection.execute(
                f"INSERT INTO {table} ({key}, payload) VALUES (?, ?) "
                f"ON CONFLICT({key}) DO UPDATE SET payload=excluded.payload",
                (value, payload),
            )

    def _get(self, table: str, key: str, value: str, model: type[ModelT]) -> ModelT | None:
        allowed = {
            "tasks": "task_id",
            "scan_results": "task_id",
            "reports": "task_id",
            "baselines": "baseline_id",
        }
        if allowed.get(table) != key:
            raise ValueError("unsupported repository table")
        with self._lock:
            row = self._connection.execute(
                f"SELECT payload FROM {table} WHERE {key} = ?", (value,)
            ).fetchone()
        return model.model_validate_json(row["payload"]) if row else None

    def save_task(self, task: ScanTask) -> None:
        self._upsert("tasks", "task_id", task.task_id, self._serialize(task))

    def get_task(self, task_id: str) -> ScanTask | None:
        return self._get("tasks", "task_id", task_id, ScanTask)

    def save_result(self, result: StoredScanResult) -> None:
        self._upsert("scan_results", "task_id", result.task.task_id, self._serialize(result))

    def get_result(self, task_id: str) -> StoredScanResult | None:
        return self._get("scan_results", "task_id", task_id, StoredScanResult)

    def save_report(self, report: ScanReport) -> None:
        self._upsert("reports", "task_id", report.task_id, self._serialize(report))

    def get_report(self, task_id: str) -> ScanReport | None:
        return self._get("reports", "task_id", task_id, ScanReport)

    def save_baseline(self, approval: BaselineApproval) -> None:
        self._upsert(
            "baselines",
            "baseline_id",
            approval.baseline.baseline_id,
            self._serialize(approval),
        )

    def get_baseline(self, baseline_id: str) -> BaselineApproval | None:
        return self._get("baselines", "baseline_id", baseline_id, BaselineApproval)

    def append_audit(self, event: AuditEvent) -> None:
        with self._lock, self._connection:
            previous = self._connection.execute(
                "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            expected = previous["event_hash"] if previous else None
            self._append_audit_locked(event, expected)

    def append_audit_atomic(
        self,
        build_event: Callable[[str | None], AuditEvent],
    ) -> AuditEvent:
        with self._lock, self._connection:
            previous = self._connection.execute(
                "SELECT event_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
            ).fetchone()
            expected = previous["event_hash"] if previous else None
            event = build_event(expected)
            self._append_audit_locked(event, expected)
            return event

    def _append_audit_locked(self, event: AuditEvent, expected: str | None) -> None:
        if event.event_hash != audit_event_digest(event):
            raise ValueError("audit event hash does not match its content")
        if event.previous_hash != expected:
            raise ValueError("audit hash chain is not contiguous")
        self._connection.execute(
            "INSERT INTO audit_events (event_id, event_hash, payload) VALUES (?, ?, ?)",
            (event.event_id, event.event_hash, self._serialize(event)),
        )

    def list_audit(self) -> tuple[AuditEvent, ...]:
        with self._lock:
            rows = self._connection.execute(
                "SELECT payload FROM audit_events ORDER BY sequence"
            ).fetchall()
        return tuple(AuditEvent.model_validate_json(row["payload"]) for row in rows)
