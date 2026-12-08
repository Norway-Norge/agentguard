"""Safe input isolation, archive extraction, and root-bound path access."""

from __future__ import annotations

import os
import re
import shutil
import stat
import tarfile
import zipfile
from collections.abc import Iterable
from pathlib import Path, PurePosixPath
from typing import IO

from agentshield.agentguard.security_pipeline.input_context.errors import InputRejected
from agentshield.agentguard.security_pipeline.input_context.models import InputPolicy, InputRejectionReason

_WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:[/\\]")
_ARCHIVE_SUFFIXES = (".zip", ".tar", ".tar.gz", ".tgz")


def is_supported_archive(path: Path) -> bool:
    name = path.name.lower()
    return any(name.endswith(suffix) for suffix in _ARCHIVE_SUFFIXES)


def normalize_relative_path(raw_path: str, *, max_depth: int) -> str:
    """Return a canonical POSIX relative path or reject it."""

    value = raw_path.replace("\\", "/")
    if value.startswith("/") or _WINDOWS_ABSOLUTE.match(raw_path):
        raise InputRejected(InputRejectionReason.ABSOLUTE_PATH, "absolute paths are not allowed")
    path = PurePosixPath(value)
    if not path.parts or any(part in {"", ".", ".."} for part in path.parts):
        raise InputRejected(InputRejectionReason.PATH_TRAVERSAL, "non-canonical path rejected")
    if len(path.parts) > max_depth:
        raise InputRejected(
            InputRejectionReason.DIRECTORY_DEPTH_LIMIT,
            "directory depth exceeds the configured limit",
        )
    return path.as_posix()


def path_within_root(root: Path, relative_path: str) -> Path:
    """Resolve an existing or future path while enforcing the task root boundary."""

    normalized = normalize_relative_path(relative_path, max_depth=10_000)
    resolved_root = root.resolve()
    candidate = (resolved_root / normalized).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise InputRejected(
            InputRejectionReason.PATH_TRAVERSAL,
            "requested path leaves the isolated task root",
        ) from exc
    return candidate


def host_filesystem_path(path: Path) -> Path:
    """Return a host-I/O path that remains usable beyond Win32 MAX_PATH."""

    resolved = path.resolve()
    if os.name != "nt":
        return resolved
    value = str(resolved)
    if value.startswith("\\\\?\\"):
        return resolved
    if value.startswith("\\\\"):
        return Path(f"\\\\?\\UNC\\{value[2:]}")
    return Path(f"\\\\?\\{value}")


class _LimitTracker:
    def __init__(self, policy: InputPolicy) -> None:
        self.policy = policy
        self.file_count = 0
        self.total_size = 0
        self.paths: set[str] = set()

    def add(self, relative_path: str, size: int) -> None:
        collision_key = relative_path.casefold()
        if collision_key in self.paths:
            raise InputRejected(
                InputRejectionReason.DUPLICATE_PATH,
                "duplicate normalized archive path rejected",
            )
        if size > self.policy.max_file_size:
            raise InputRejected(
                InputRejectionReason.FILE_SIZE_LIMIT,
                "single file exceeds the configured limit",
            )
        self.paths.add(collision_key)
        self.file_count += 1
        self.total_size += size
        if self.file_count > self.policy.max_file_count:
            raise InputRejected(
                InputRejectionReason.FILE_COUNT_LIMIT,
                "file count exceeds the configured limit",
            )
        if self.total_size > self.policy.max_total_size:
            raise InputRejected(
                InputRejectionReason.TOTAL_SIZE_LIMIT,
                "expanded content exceeds the configured limit",
            )


def _write_stream(source: IO[bytes], destination: Path, expected_size: int) -> None:
    written = 0
    with host_filesystem_path(destination).open("wb") as output:
        while chunk := source.read(1024 * 1024):
            written += len(chunk)
            if written > expected_size:
                raise InputRejected(
                    InputRejectionReason.TOTAL_SIZE_LIMIT,
                    "archive expanded beyond its declared size",
                )
            output.write(chunk)
    if written != expected_size:
        raise InputRejected(
            InputRejectionReason.UNSUPPORTED_ARCHIVE,
            "archive entry size does not match its metadata",
        )


def _copy_file_contents_and_mode(source: Path, destination: Path) -> None:
    """Copy scan input without carrying invalid archive timestamps on Windows."""

    filesystem_source = host_filesystem_path(source)
    filesystem_destination = host_filesystem_path(destination)
    shutil.copyfile(filesystem_source, filesystem_destination)
    try:
        filesystem_destination.chmod(stat.S_IMODE(filesystem_source.stat().st_mode))
    except OSError:
        # Readability is the security requirement; timestamps and mode metadata
        # are not evidence and some extracted corpora contain invalid Win32 data.
        pass


def _validated_entries(
    entries: Iterable[tuple[str, int]], policy: InputPolicy
) -> list[tuple[str, int]]:
    tracker = _LimitTracker(policy)
    result: list[tuple[str, int]] = []
    for raw_path, size in entries:
        normalized = normalize_relative_path(raw_path, max_depth=policy.max_directory_depth)
        tracker.add(normalized, size)
        result.append((normalized, size))
    return result


def _extract_zip(source: Path, destination: Path, policy: InputPolicy) -> None:
    try:
        archive = zipfile.ZipFile(source)
    except (OSError, zipfile.BadZipFile) as exc:
        raise InputRejected(
            InputRejectionReason.UNSUPPORTED_ARCHIVE, "invalid ZIP archive"
        ) from exc
    with archive:
        files = [entry for entry in archive.infolist() if not entry.is_dir()]
        for entry in files:
            mode = entry.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise InputRejected(
                    InputRejectionReason.SYMLINK_NOT_ALLOWED,
                    "archive symbolic links are not allowed",
                )
        validated = _validated_entries(
            ((entry.filename, entry.file_size) for entry in files), policy
        )
        for entry, (relative_path, size) in zip(files, validated, strict=True):
            target = path_within_root(destination, relative_path)
            filesystem_target = host_filesystem_path(target)
            filesystem_target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(entry, "r") as stream:
                _write_stream(stream, filesystem_target, size)
            mode = entry.external_attr >> 16
            if mode & stat.S_IXUSR:
                filesystem_target.chmod(filesystem_target.stat().st_mode | stat.S_IXUSR)


def _extract_tar(source: Path, destination: Path, policy: InputPolicy) -> None:
    try:
        archive = tarfile.open(source, mode="r:*")
    except (OSError, tarfile.TarError) as exc:
        raise InputRejected(
            InputRejectionReason.UNSUPPORTED_ARCHIVE, "invalid TAR archive"
        ) from exc
    with archive:
        members = [member for member in archive.getmembers() if not member.isdir()]
        if any(not member.isfile() for member in members):
            raise InputRejected(
                InputRejectionReason.SYMLINK_NOT_ALLOWED,
                "archive links and special files are not allowed",
            )
        validated = _validated_entries(((member.name, member.size) for member in members), policy)
        for member, (relative_path, size) in zip(members, validated, strict=True):
            target = path_within_root(destination, relative_path)
            filesystem_target = host_filesystem_path(target)
            filesystem_target.parent.mkdir(parents=True, exist_ok=True)
            stream = archive.extractfile(member)
            if stream is None:
                raise InputRejected(
                    InputRejectionReason.UNSUPPORTED_ARCHIVE,
                    "archive file entry could not be read",
                )
            with stream:
                _write_stream(stream, filesystem_target, size)
            if member.mode & stat.S_IXUSR:
                filesystem_target.chmod(filesystem_target.stat().st_mode | stat.S_IXUSR)


def _copy_directory(source: Path, destination: Path, policy: InputPolicy) -> None:
    entries = sorted(source.rglob("*"))
    if any(path.is_symlink() for path in entries):
        raise InputRejected(
            InputRejectionReason.SYMLINK_NOT_ALLOWED,
            "symbolic links are not allowed in local inputs",
        )
    files = [path for path in entries if not path.is_dir()]
    tracker = _LimitTracker(policy)
    planned: list[tuple[Path, str, int]] = []
    for path in files:
        relative_path = normalize_relative_path(
            path.relative_to(source).as_posix(),
            max_depth=policy.max_directory_depth,
        )
        size = path.stat().st_size
        tracker.add(relative_path, size)
        planned.append((path, relative_path, size))
    for path, relative_path, _ in planned:
        target = path_within_root(destination, relative_path)
        filesystem_target = host_filesystem_path(target)
        filesystem_target.parent.mkdir(parents=True, exist_ok=True)
        _copy_file_contents_and_mode(path, filesystem_target)


def isolate_local_input(
    source: Path,
    destination: Path,
    policy: InputPolicy,
    *,
    allow_skill_descriptor: bool = False,
) -> None:
    """Copy or extract a supported local input into a fresh task directory."""

    if destination.exists():
        raise ValueError("isolated destination must not already exist")
    destination.mkdir(parents=True)
    try:
        if source.is_dir():
            _copy_directory(source, destination, policy)
        elif source.is_file() and source.name.casefold() == "skill.md":
            size = source.stat().st_size
            _LimitTracker(policy).add("SKILL.md", size)
            _copy_file_contents_and_mode(source, destination / "SKILL.md")
        elif (
            source.is_file()
            and allow_skill_descriptor
            and source.suffix.casefold() in {".md", ".yaml", ".yml"}
        ):
            size = source.stat().st_size
            relative = normalize_relative_path(
                source.name,
                max_depth=policy.max_directory_depth,
            )
            _LimitTracker(policy).add(relative, size)
            _copy_file_contents_and_mode(source, destination / relative)
        elif source.is_file() and is_supported_archive(source):
            if source.name.lower().endswith(".zip"):
                _extract_zip(source, destination, policy)
            else:
                _extract_tar(source, destination, policy)
        elif source.is_file():
            reason = (
                InputRejectionReason.UNSUPPORTED_ARCHIVE
                if source.suffix.lower() in {".gz", ".rar", ".7z"}
                else InputRejectionReason.UNSUPPORTED_INPUT
            )
            raise InputRejected(
                reason,
                "only directories, supported archives, SKILL.md, and explicit Skill descriptors",
            )
        else:
            raise InputRejected(InputRejectionReason.UNSUPPORTED_INPUT, "input does not exist")
    except Exception:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def executable_bit(path: Path) -> bool:
    return bool(path.stat().st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)) or (
        os.name == "nt" and path.suffix.casefold() in {".bat", ".cmd", ".exe", ".ps1"}
    )
