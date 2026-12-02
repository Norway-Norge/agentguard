"""Cross-platform process lock for the combined MCP and Skill dynamic worker."""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from types import TracebackType
from typing import BinaryIO


class DynamicWorkerAlreadyRunningError(RuntimeError):
    """Another worker process already owns the runtime queue."""


class DynamicWorkerProcessLock:
    """Hold a one-byte OS lock for the lifetime of a worker process."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve()
        self._handle: BinaryIO | None = None

    def __enter__(self) -> DynamicWorkerProcessLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        del exc_type, exc, traceback
        self.release()

    def acquire(self) -> None:
        if self._handle is not None:
            return
        self.path.parent.mkdir(parents=True, exist_ok=True)
        handle = self.path.open("a+b")
        if self.path.stat().st_size == 0:
            handle.write(b"\0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                fcntl = importlib.import_module("fcntl")
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            handle.close()
            raise DynamicWorkerAlreadyRunningError(
                f"dynamic worker lock is already held: {self.path}"
            ) from exc
        self._handle = handle

    def release(self) -> None:
        handle = self._handle
        if handle is None:
            return
        try:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl = importlib.import_module("fcntl")
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        finally:
            handle.close()
            self._handle = None
