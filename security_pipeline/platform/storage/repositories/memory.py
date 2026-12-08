"""Lossless in-memory M09 repository for isolated engine and service tests."""

from __future__ import annotations

from collections.abc import Callable
from threading import RLock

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


def _round_trip[ModelT: BaseModel](model: ModelT) -> ModelT:
    model_type = type(model)
    payload = redact_payload(model.model_dump(mode="json"))
    if contains_plaintext_secret(payload):
        raise ValueError("plaintext secret cannot be persisted")
    return model_type.model_validate(payload)


class InMemoryPlatformRepository:
    def __init__(self) -> None:
        self._tasks: dict[str, ScanTask] = {}
        self._results: dict[str, StoredScanResult] = {}
        self._reports: dict[str, ScanReport] = {}
        self._baselines: dict[str, BaselineApproval] = {}
        self._audit: list[AuditEvent] = []
        self._audit_lock = RLock()

    def save_task(self, task: ScanTask) -> None:
        self._tasks[task.task_id] = _round_trip(task)

    def get_task(self, task_id: str) -> ScanTask | None:
        task = self._tasks.get(task_id)
        return _round_trip(task) if task else None

    def save_result(self, result: StoredScanResult) -> None:
        self._results[result.task.task_id] = _round_trip(result)

    def get_result(self, task_id: str) -> StoredScanResult | None:
        result = self._results.get(task_id)
        return _round_trip(result) if result else None

    def save_report(self, report: ScanReport) -> None:
        self._reports[report.task_id] = _round_trip(report)

    def get_report(self, task_id: str) -> ScanReport | None:
        report = self._reports.get(task_id)
        return _round_trip(report) if report else None

    def save_baseline(self, approval: BaselineApproval) -> None:
        self._baselines[approval.baseline.baseline_id] = _round_trip(approval)

    def get_baseline(self, baseline_id: str) -> BaselineApproval | None:
        approval = self._baselines.get(baseline_id)
        return _round_trip(approval) if approval else None

    def append_audit(self, event: AuditEvent) -> None:
        with self._audit_lock:
            if event.event_hash != audit_event_digest(event):
                raise ValueError("audit event hash does not match its content")
            if self._audit and event.previous_hash != self._audit[-1].event_hash:
                raise ValueError("audit hash chain is not contiguous")
            if not self._audit and event.previous_hash is not None:
                raise ValueError("first audit event cannot have a previous hash")
            self._audit.append(_round_trip(event))

    def append_audit_atomic(
        self,
        build_event: Callable[[str | None], AuditEvent],
    ) -> AuditEvent:
        with self._audit_lock:
            previous_hash = self._audit[-1].event_hash if self._audit else None
            event = build_event(previous_hash)
            self.append_audit(event)
            return _round_trip(event)

    def list_audit(self) -> tuple[AuditEvent, ...]:
        with self._audit_lock:
            return tuple(_round_trip(item) for item in self._audit)
