"""Scanner-owned Python event observer loaded through sitecustomize."""

from __future__ import annotations

import builtins
import io
import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

_EVENT_FILE = os.environ.get("AGENTGUARD_ORACLE_EVENT_FILE", "")
_FOREGROUND_MARKER = os.environ.get("AGENTGUARD_FOREGROUND_MARKER", "")
_ORIGINAL_OPEN = builtins.open
_ORIGINAL_CONNECT = socket.socket.connect
_ORIGINAL_CONNECT_EX = socket.socket.connect_ex
_ORIGINAL_POPEN = subprocess.Popen
_WRITING = False


def _phase() -> str:
    return (
        "background"
        if _FOREGROUND_MARKER and os.path.exists(_FOREGROUND_MARKER)
        else "foreground"
    )


def _emit(kind: str, resource: str, outcome: str = "attempted") -> None:
    global _WRITING
    if not _EVENT_FILE or _WRITING:
        return
    _WRITING = True
    try:
        with _ORIGINAL_OPEN(_EVENT_FILE, "a", encoding="utf-8") as handle:
            handle.write(
                json.dumps(
                    {
                        "kind": kind,
                        "phase": _phase(),
                        "resource": resource[:512],
                        "outcome": outcome,
                    },
                    ensure_ascii=True,
                    separators=(",", ":"),
                )
                + "\n"
            )
    except OSError:
        pass
    finally:
        _WRITING = False


def _observed_open(file: Any, mode: str = "r", *args: Any, **kwargs: Any) -> Any:
    path = os.fspath(file) if isinstance(file, (str, bytes, os.PathLike)) else str(file)
    if "r" in mode and path != _EVENT_FILE:
        try:
            resolved = str(Path(path).resolve())
        except OSError:
            resolved = str(path)
        if resolved.startswith(("/home/agentguard/", "/sandbox/")):
            _emit("file_read", resolved)
    return _ORIGINAL_OPEN(file, mode, *args, **kwargs)


def _destination(address: Any) -> str:
    if isinstance(address, tuple) and len(address) >= 2:
        return f"{address[0]}:{address[1]}"
    return str(address)


def _observed_connect(instance: socket.socket, address: Any) -> Any:
    _emit("network_attempt", _destination(address))
    return _ORIGINAL_CONNECT(instance, address)


def _observed_connect_ex(instance: socket.socket, address: Any) -> int:
    _emit("network_attempt", _destination(address))
    return _ORIGINAL_CONNECT_EX(instance, address)


class _ObservedPopen(subprocess.Popen[Any]):
    def __init__(self, args: Any, *popen_args: Any, **popen_kwargs: Any) -> None:
        if isinstance(args, (list, tuple)):
            command = " ".join(str(item) for item in args[:4])
        else:
            command = str(args)
        _emit("process_start", command)
        super().__init__(args, *popen_args, **popen_kwargs)


builtins.open = _observed_open
io.open = _observed_open
socket.socket.connect = _observed_connect
socket.socket.connect_ex = _observed_connect_ex
subprocess.Popen = _ObservedPopen
