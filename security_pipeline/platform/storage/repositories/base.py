"""Persistence port used by the M09 application layer."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from agentshield.agentguard.security_pipeline.platform.models import (
    AuditEvent,
    BaselineApproval,
    ScanReport,
    ScanTask,
    StoredScanResult,
)


class PlatformRepository(Protocol):
    def save_task(self, task: ScanTask) -> None: ...

    def get_task(self, task_id: str) -> ScanTask | None: ...

    def save_result(self, result: StoredScanResult) -> None: ...

    def get_result(self, task_id: str) -> StoredScanResult | None: ...

    def save_report(self, report: ScanReport) -> None: ...

    def get_report(self, task_id: str) -> ScanReport | None: ...

    def save_baseline(self, approval: BaselineApproval) -> None: ...

    def get_baseline(self, baseline_id: str) -> BaselineApproval | None: ...

    def append_audit(self, event: AuditEvent) -> None: ...

    def append_audit_atomic(
        self,
        build_event: Callable[[str | None], AuditEvent],
    ) -> AuditEvent: ...

    def list_audit(self) -> tuple[AuditEvent, ...]: ...
