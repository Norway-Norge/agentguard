"""Controlled staging for browser uploads and credential-free HTTPS sources."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import shutil
import socket
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from secrets import token_hex
from typing import BinaryIO
from urllib.parse import urljoin, urlsplit

import httpx

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.hashing import stable_directory_hash
from agentshield.agentguard.security_pipeline.input_context.safety import (
    is_supported_archive,
    path_within_root,
)


class StagingError(ValueError):
    """Raised before task creation when source material cannot be staged safely."""


class TargetHashMismatchError(StagingError):
    """Raised when caller-supplied integrity evidence does not match staged bytes/content."""


@dataclass(frozen=True)
class StagedInput:
    reference: str
    target_hash: str
    upload_hash: str | None = None


def _safe_filename(raw: str) -> str:
    if not raw or "\x00" in raw or Path(raw).name != raw or raw in {".", ".."}:
        raise StagingError("upload filename must be a plain basename")
    return raw


def _filesystem_path(path: Path) -> Path:
    """Use the Win32 extended path form for recursive artifact operations."""

    resolved = path.resolve()
    if os.name != "nt":
        return resolved
    value = str(resolved)
    if value.startswith("\\\\?\\"):
        return resolved
    if value.startswith("\\\\"):
        return Path(f"\\\\?\\UNC\\{value[2:]}")
    return Path(f"\\\\?\\{value}")


DnsResolver = Callable[[str, int], Sequence[str]]


def _default_dns_resolver(host: str, port: int) -> Sequence[str]:
    return tuple(
        sorted(
            {str(item[4][0]) for item in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
        )
    )


def _validate_public_https_url(
    raw_url: str,
    *,
    dns_resolver: DnsResolver = _default_dns_resolver,
) -> str:
    parsed = urlsplit(raw_url)
    if (
        parsed.scheme.casefold() != "https"
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise StagingError("source URL must be credential-free HTTPS")
    try:
        addresses = {
            ipaddress.ip_address(item) for item in dns_resolver(parsed.hostname, parsed.port or 443)
        }
    except (OSError, ValueError, socket.gaierror) as exc:
        raise StagingError("source URL host could not be resolved safely") from exc
    if not addresses or any(not address.is_global for address in addresses):
        raise StagingError("source URL must resolve only to public network addresses")
    return raw_url


class StagedInputStore:
    """Own staged source bytes and expose only root-bound archive references."""

    def __init__(
        self,
        root: Path,
        *,
        max_upload_bytes: int = 50 * 1024 * 1024,
        fetch_timeout_seconds: float = 30.0,
        dns_resolver: DnsResolver = _default_dns_resolver,
        http_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_upload_bytes = max_upload_bytes
        self.fetch_timeout_seconds = fetch_timeout_seconds
        self.dns_resolver = dns_resolver
        self.http_transport = http_transport
        self.contexts = InputContextService()

    def stage_upload(
        self,
        stream: BinaryIO,
        filename: str,
        *,
        target_type: TargetType,
        expected_upload_hash: str,
        rule_version: str,
    ) -> StagedInput:
        name = _safe_filename(filename)
        stage_id = token_hex(16)
        stage_root = self.root / "staged" / stage_id
        stage_root.mkdir(parents=True)
        try:
            source, destination = self._upload_destination(stage_root, name, target_type)
            destination.parent.mkdir(parents=True, exist_ok=True)
            digest = self._copy_bounded(stream, destination)
            if digest != expected_upload_hash:
                raise TargetHashMismatchError("uploaded bytes do not match the supplied SHA-256")
            target_hash = self._preflight(
                source,
                target_type=target_type,
                rule_version=rule_version,
                stage_id=stage_id,
            )
            return StagedInput(
                reference=self._reference(source),
                target_hash=target_hash,
                upload_hash=digest,
            )
        except Exception:
            shutil.rmtree(stage_root, ignore_errors=True)
            raise

    def stage_url(
        self,
        source_url: str,
        *,
        target_type: TargetType,
        expected_target_hash: str,
        rule_version: str,
    ) -> StagedInput:
        url = _validate_public_https_url(source_url, dns_resolver=self.dns_resolver)
        stage_id = token_hex(16)
        stage_root = self.root / "staged" / stage_id
        stage_root.mkdir(parents=True)
        try:
            source = self._retrieve(url, stage_root, target_type)
            target_hash = self._preflight(
                source,
                target_type=target_type,
                rule_version=rule_version,
                stage_id=stage_id,
            )
            if target_hash != expected_target_hash:
                raise TargetHashMismatchError(
                    "retrieved source content does not match the supplied target SHA-256"
                )
            return StagedInput(reference=self._reference(source), target_hash=target_hash)
        except Exception:
            shutil.rmtree(stage_root, ignore_errors=True)
            raise

    def resolve(self, reference: str) -> Path:
        prefix = "archive-ref://"
        if not reference.startswith(prefix):
            raise StagingError("static worker accepts staged archive references only")
        candidate = path_within_root(self.root, reference.removeprefix(prefix))
        if not candidate.exists():
            raise StagingError("staged input no longer exists")
        return candidate

    def cleanup(self, reference: str) -> None:
        source = self.resolve(reference)
        relative = source.relative_to(self.root)
        if len(relative.parts) < 3 or relative.parts[0] != "staged":
            raise StagingError("cleanup reference is outside the staged input namespace")
        stage_root = (self.root / relative.parts[0] / relative.parts[1]).resolve()
        stage_root.relative_to(self.root)
        shutil.rmtree(stage_root, ignore_errors=True)

    def pin_dynamic_source(self, source_root: Path, target_hash: str) -> str:
        """Persist the already-isolated source snapshot for authorized dynamic jobs."""
        source = source_root.resolve()
        source_io = _filesystem_path(source)
        if not source_io.is_dir() or stable_directory_hash(source_io) != target_hash:
            raise TargetHashMismatchError(
                "dynamic source snapshot does not match the static target"
            )
        destination = (self.root / "dynamic" / target_hash).resolve()
        destination.relative_to(self.root)
        if destination.exists():
            if stable_directory_hash(_filesystem_path(destination)) != target_hash:
                raise TargetHashMismatchError(
                    "existing dynamic artifact failed integrity validation"
                )
            return f"dynamic-ref://{target_hash}"
        temporary = self.root / "dynamic" / f".{target_hash}.{token_hex(6)}"
        temporary.parent.mkdir(parents=True, exist_ok=True)
        try:
            temporary_io = _filesystem_path(temporary)
            shutil.copytree(source_io, temporary_io)
            if stable_directory_hash(temporary_io) != target_hash:
                raise TargetHashMismatchError("copied dynamic artifact failed integrity validation")
            try:
                temporary.replace(destination)
            except FileExistsError:
                shutil.rmtree(temporary, ignore_errors=True)
        except Exception:
            shutil.rmtree(_filesystem_path(temporary), ignore_errors=True)
            raise
        return f"dynamic-ref://{target_hash}"

    def resolve_dynamic(self, reference: str, *, expected_hash: str) -> Path:
        prefix = "dynamic-ref://"
        if reference != f"{prefix}{expected_hash}":
            raise StagingError("dynamic source reference is not bound to the authorized hash")
        source = (self.root / "dynamic" / expected_hash).resolve()
        source.relative_to(self.root)
        source_io = _filesystem_path(source)
        if not source_io.is_dir() or stable_directory_hash(source_io) != expected_hash:
            raise TargetHashMismatchError("dynamic source artifact failed integrity validation")
        return source

    def _upload_destination(
        self,
        stage_root: Path,
        filename: str,
        target_type: TargetType,
    ) -> tuple[Path, Path]:
        candidate = stage_root / filename
        if is_supported_archive(candidate):
            return candidate, candidate
        suffix = candidate.suffix.casefold()
        if target_type is TargetType.SKILL and suffix != ".md":
            raise StagingError("Skill upload must be a Markdown file or a supported ZIP/TAR archive")
        if target_type is TargetType.MCP_SOURCE and suffix not in {
            ".py",
            ".js",
            ".ts",
            ".json",
        }:
            raise StagingError("MCP upload must be source code or a supported ZIP/TAR archive")
        source = stage_root / "source"
        destination = source / ("SKILL.md" if target_type is TargetType.SKILL else filename)
        return source, destination

    def _copy_bounded(self, stream: BinaryIO, destination: Path) -> str:
        digest = hashlib.sha256()
        written = 0
        with destination.open("wb") as output:
            while chunk := stream.read(1024 * 1024):
                written += len(chunk)
                if written > self.max_upload_bytes:
                    raise StagingError("upload exceeds the configured byte limit")
                digest.update(chunk)
                output.write(chunk)
        if written == 0:
            raise StagingError("empty uploads are not accepted")
        return digest.hexdigest()

    def _preflight(
        self,
        source: Path,
        *,
        target_type: TargetType,
        rule_version: str,
        stage_id: str,
    ) -> str:
        workspace = self.root / "preflight" / stage_id
        try:
            context = self.contexts.prepare_local(
                source,
                workspace,
                target_type=target_type,
                rule_config_version=rule_version,
            )
            return context.resolved_input.target_hash
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

    def _reference(self, source: Path) -> str:
        relative = source.resolve().relative_to(self.root).as_posix()
        return f"archive-ref://{relative}"

    def _retrieve(self, url: str, stage_root: Path, target_type: TargetType) -> Path:
        path = urlsplit(url).path
        name = Path(path).name
        probe = stage_root / (name or "repository")
        if is_supported_archive(probe):
            self._download(url, probe)
            return probe
        if Path(path).suffix.casefold() in {".md", ".py", ".js", ".ts", ".json"}:
            source = stage_root / "source"
            destination_name = (
                "SKILL.md"
                if target_type is TargetType.SKILL and Path(path).suffix.casefold() == ".md"
                else _safe_filename(name)
            )
            self._download(url, source / destination_name)
            return source
        source = stage_root / "source"
        self._clone(url, source)
        return source

    def _download(self, url: str, destination: Path) -> None:
        destination.parent.mkdir(parents=True, exist_ok=True)
        current = url
        with httpx.Client(
            timeout=self.fetch_timeout_seconds,
            follow_redirects=False,
            transport=self.http_transport,
        ) as client:
            for _ in range(4):
                _validate_public_https_url(current, dns_resolver=self.dns_resolver)
                with client.stream(
                    "GET",
                    current,
                    headers={"Accept": "application/octet-stream"},
                ) as response:
                    if response.status_code in {301, 302, 303, 307, 308}:
                        location = response.headers.get("location")
                        if not location:
                            raise StagingError("source redirect omitted its destination")
                        current = urljoin(current, location)
                        continue
                    response.raise_for_status()
                    digest = hashlib.sha256()
                    written = 0
                    with destination.open("wb") as output:
                        for chunk in response.iter_bytes(1024 * 1024):
                            written += len(chunk)
                            if written > self.max_upload_bytes:
                                raise StagingError("download exceeds the configured byte limit")
                            digest.update(chunk)
                            output.write(chunk)
                    if written == 0:
                        raise StagingError("downloaded source is empty")
                    return
        raise StagingError("source URL exceeded the redirect limit")

    def _clone(self, url: str, destination: Path) -> None:
        environment = {
            **os.environ,
            "GIT_TERMINAL_PROMPT": "0",
            "GCM_INTERACTIVE": "Never",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        }
        try:
            subprocess.run(
                [
                    "git",
                    "-c",
                    "credential.helper=",
                    "-c",
                    "protocol.file.allow=never",
                    "-c",
                    "protocol.ext.allow=never",
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--no-tags",
                    url,
                    str(destination),
                ],
                check=True,
                capture_output=True,
                timeout=self.fetch_timeout_seconds,
                env=environment,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise StagingError("credential-free shallow Git retrieval failed") from exc
        shutil.rmtree(destination / ".git", ignore_errors=True)
