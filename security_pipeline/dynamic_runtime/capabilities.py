"""Read-only Docker and dynamic-runtime capability discovery."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections.abc import Callable

from pydantic import BaseModel, ConfigDict

from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicProfile,
    OracleProviderKind,
    OracleProviderStatus,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DockerSandboxPolicy

_DOCKER_PROBE_TIMEOUT_SECONDS = 5
_CAPABILITY_CACHE_TTL_SECONDS = 15.0


class OracleProviderCapability(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: OracleProviderKind
    status: OracleProviderStatus
    reason: str


class RuntimeCapabilities(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    docker_available: bool
    linux_containers: bool
    server_version: str | None
    sandbox_available: bool
    supported_runtimes: tuple[str, ...]
    supported_transports: tuple[str, ...]
    transport_discovery_available: bool = False
    transport_discovery_methods: tuple[str, ...] = ()
    oracle_providers: tuple[OracleProviderKind, ...]
    oracle_provider_statuses: tuple[OracleProviderCapability, ...]
    dynamic_profiles: tuple[DynamicProfile, ...]
    missing_images: tuple[str, ...]
    reason: str


def _run(*args: str) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=_DOCKER_PROBE_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return subprocess.CompletedProcess(args, 124, "", type(exc).__name__)


def detect_runtime_capabilities(
    policy: DockerSandboxPolicy | None = None,
) -> RuntimeCapabilities:
    selected = policy or DockerSandboxPolicy()
    version = _run(
        "docker",
        "version",
        "--format",
        "{{json .Server}}",
    )
    if version.returncode != 0:
        return RuntimeCapabilities(
            docker_available=False,
            linux_containers=False,
            server_version=None,
            sandbox_available=False,
            supported_runtimes=(),
            supported_transports=(),
            oracle_providers=(),
            oracle_provider_statuses=tuple(
                OracleProviderCapability(
                    provider=provider,
                    status=OracleProviderStatus.FAILED,
                    reason="Docker Engine is unavailable",
                )
                for provider in OracleProviderKind
            ),
            dynamic_profiles=(),
            missing_images=(selected.python_image, selected.node_image, selected.go_image),
            reason="Docker Engine is unavailable",
        )
    try:
        payload = json.loads(version.stdout)
    except (json.JSONDecodeError, TypeError):
        return RuntimeCapabilities(
            docker_available=False,
            linux_containers=False,
            server_version=None,
            sandbox_available=False,
            supported_runtimes=(),
            supported_transports=(),
            oracle_providers=(),
            oracle_provider_statuses=tuple(
                OracleProviderCapability(
                    provider=provider,
                    status=OracleProviderStatus.FAILED,
                    reason="Docker capability response is invalid",
                )
                for provider in OracleProviderKind
            ),
            dynamic_profiles=(),
            missing_images=(selected.python_image, selected.node_image, selected.go_image),
            reason="Docker Engine returned an invalid capability response",
        )
    images = (selected.python_image, selected.node_image, selected.go_image)
    linux = str(payload.get("Os", "")).casefold() == "linux"
    if not linux:
        return RuntimeCapabilities(
            docker_available=True,
            linux_containers=False,
            server_version=str(payload.get("Version") or ""),
            sandbox_available=False,
            supported_runtimes=(),
            supported_transports=(),
            oracle_providers=(),
            oracle_provider_statuses=tuple(
                OracleProviderCapability(
                    provider=provider,
                    status=OracleProviderStatus.FAILED,
                    reason="Docker Engine is not using Linux containers",
                )
                for provider in OracleProviderKind
            ),
            dynamic_profiles=(),
            missing_images=(),
            reason="Docker Engine is not using Linux containers",
        )

    inventory = _run(
        "docker",
        "image",
        "ls",
        "--format",
        "{{.Repository}}:{{.Tag}}",
    )
    if inventory.returncode != 0:
        detail = inventory.stderr.strip() or "unknown Docker error"
        return RuntimeCapabilities(
            docker_available=True,
            linux_containers=True,
            server_version=str(payload.get("Version") or ""),
            sandbox_available=False,
            supported_runtimes=(),
            supported_transports=(),
            oracle_providers=(),
            oracle_provider_statuses=tuple(
                OracleProviderCapability(
                    provider=provider,
                    status=OracleProviderStatus.FAILED,
                    reason="Docker runtime image inventory is unavailable",
                )
                for provider in OracleProviderKind
            ),
            dynamic_profiles=(),
            missing_images=(),
            reason=f"Docker runtime image inventory is unavailable: {detail}",
        )

    available_images = {line.strip() for line in inventory.stdout.splitlines() if line.strip()}
    missing = tuple(image for image in images if image not in available_images)
    supported_runtimes: list[str] = []
    # The Python image hosts the scanner-owned protocol probe and controlled
    # sink, so it is the base requirement for every target runtime.
    if selected.python_image in available_images:
        supported_runtimes.append("python")
        if selected.node_image in available_images:
            supported_runtimes.append("node")
        if selected.go_image in available_images:
            supported_runtimes.append("go")
    ready = bool(supported_runtimes)
    return RuntimeCapabilities(
        docker_available=True,
        linux_containers=linux,
        server_version=str(payload.get("Version") or ""),
        sandbox_available=ready,
        supported_runtimes=tuple(supported_runtimes),
        supported_transports=("stdio", "sse", "streamable-http") if ready else (),
        transport_discovery_available=ready,
        transport_discovery_methods=(
            "stdio_initialize_tools_list",
            "sse_initialize_tools_list",
            "streamable_http_initialize_tools_list",
        )
        if ready
        else (),
        oracle_providers=(
            OracleProviderKind.MCP_TRANSCRIPT,
            OracleProviderKind.DOCKER_LIFECYCLE,
            OracleProviderKind.FILESYSTEM_DIFF,
            OracleProviderKind.CONTROLLED_SINK,
            OracleProviderKind.CANARY,
        )
        if ready
        else (),
        oracle_provider_statuses=tuple(
            OracleProviderCapability(
                provider=provider,
                status=(OracleProviderStatus.READY if ready else OracleProviderStatus.FAILED),
                reason=(
                    "provider is available outside the target container"
                    if ready
                    else "fixed images or Linux container support are unavailable"
                ),
            )
            for provider in OracleProviderKind
        ),
        dynamic_profiles=tuple(DynamicProfile) if ready else (),
        missing_images=missing,
        reason=(
            "dynamic MCP sandbox is ready for " + ", ".join(supported_runtimes)
            if ready
            else "fixed runtime images are missing"
        ),
    )


class CachedRuntimeCapabilityProbe:
    """Bound concurrent API probes and briefly reuse the same Docker snapshot."""

    def __init__(
        self,
        *,
        provider: Callable[[], RuntimeCapabilities] = detect_runtime_capabilities,
        ttl_seconds: float = _CAPABILITY_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.provider = provider
        self.ttl_seconds = ttl_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._cached: RuntimeCapabilities | None = None
        self._expires_at = 0.0

    def __call__(self) -> RuntimeCapabilities:
        now = self.clock()
        if self._cached is not None and now < self._expires_at:
            return self._cached
        with self._lock:
            now = self.clock()
            if self._cached is not None and now < self._expires_at:
                return self._cached
            result = self.provider()
            self._cached = result
            self._expires_at = self.clock() + self.ttl_seconds
            return result
