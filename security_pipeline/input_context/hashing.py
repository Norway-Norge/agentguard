"""Stable logical-content hashes independent of file order and temporary paths."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from agentshield.agentguard.security_pipeline.input_context.safety import (
    host_filesystem_path,
    path_within_root,
)


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with host_filesystem_path(path).open("rb") as stream:
        while chunk := stream.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def stable_directory_hash(root: Path) -> str:
    """Hash canonical relative paths, sizes, and file contents in sorted order."""

    manifest: list[tuple[str, int, str]] = []
    for path in sorted(root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()):
        relative_path = path.relative_to(root).as_posix()
        safe_path = path_within_root(root, relative_path)
        filesystem_path = host_filesystem_path(safe_path)
        if not filesystem_path.is_file():
            continue
        manifest.append((relative_path, filesystem_path.stat().st_size, file_sha256(safe_path)))
    payload = json.dumps(manifest, ensure_ascii=False, separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()
