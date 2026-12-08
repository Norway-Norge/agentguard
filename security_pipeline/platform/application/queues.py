"""Separate static and dynamic queues with frozen worker permissions."""

from __future__ import annotations

from collections import deque
from threading import Lock

from pydantic import Field, model_validator

from agentshield.agentguard.security_pipeline.platform.models import PlatformModel, QueueName


class WorkerProfile(PlatformModel):
    queue: QueueName
    network_access: bool
    dynamic_execution: bool
    database_write: bool = False
    permissions: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def isolate_dynamic_permissions(self) -> WorkerProfile:
        if self.queue is QueueName.STATIC and (self.network_access or self.dynamic_execution):
            raise ValueError("static workers cannot use network or dynamic execution")
        if self.queue is QueueName.DYNAMIC and not (self.network_access and self.dynamic_execution):
            raise ValueError("dynamic workers require isolated execution permissions")
        if self.database_write:
            raise ValueError("engine workers must persist through the application service")
        return self


STATIC_WORKER = WorkerProfile(
    queue=QueueName.STATIC,
    network_access=False,
    dynamic_execution=False,
    permissions=("read_staged_source", "emit_contracts"),
)
DYNAMIC_WORKER = WorkerProfile(
    queue=QueueName.DYNAMIC,
    network_access=True,
    dynamic_execution=True,
    permissions=("read_authorization_reference", "isolated_tool_call", "emit_contracts"),
)


class TaskQueue:
    def __init__(self) -> None:
        self._queues: dict[QueueName, deque[str]] = {
            QueueName.STATIC: deque(),
            QueueName.DYNAMIC: deque(),
        }
        self._lock = Lock()

    def enqueue(self, queue: QueueName, task_id: str) -> None:
        with self._lock:
            self._queues[queue].append(task_id)

    def dequeue(self, queue: QueueName) -> str | None:
        with self._lock:
            return self._queues[queue].popleft() if self._queues[queue] else None

    def pending(self, queue: QueueName) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._queues[queue])

    @staticmethod
    def profile(queue: QueueName) -> WorkerProfile:
        return STATIC_WORKER if queue is QueueName.STATIC else DYNAMIC_WORKER
