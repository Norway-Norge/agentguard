"""Package-manager-aware version pin classification for MCP launchers."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path


class PinStatus(StrEnum):
    EXACT_PINNED = "EXACT_PINNED"
    DIGEST_PINNED = "DIGEST_PINNED"
    TAG_PINNED = "TAG_PINNED"
    RANGE = "RANGE"
    UNPINNED = "UNPINNED"


@dataclass(frozen=True)
class ArtifactReference:
    package_manager: str
    artifact: str
    version_spec: str | None
    pin_status: PinStatus
    evidence: str

    @property
    def strongly_pinned(self) -> bool:
        return self.pin_status in {PinStatus.EXACT_PINNED, PinStatus.DIGEST_PINNED}


_EXACT_VERSION = re.compile(r"^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
_RANGE_MARKERS = re.compile(r"[<>=~^*|\s]")
_OPTIONS_WITH_VALUE = {
    "--cache",
    "--package",
    "--prefix",
    "--registry",
    "--script-shell",
    "-p",
}
_DOCKER_OPTIONS_WITH_VALUE = {
    "--env",
    "--env-file",
    "--name",
    "--network",
    "--platform",
    "--publish",
    "--volume",
    "-e",
    "-p",
    "-v",
}


def _command_name(command: str | None) -> str:
    if not command:
        return ""
    name = Path(command.replace("\\", "/")).name.casefold()
    return re.sub(r"\.(?:cmd|exe|bat)$", "", name)


def _first_package_argument(
    args: tuple[str, ...],
    *,
    options_with_value: set[str] = _OPTIONS_WITH_VALUE,
) -> str | None:
    skip_next = False
    for index, token in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        if token.startswith("--package="):
            return token.split("=", 1)[1]
        if token in {"--package", "-p"} and index + 1 < len(args):
            return args[index + 1]
        if token in options_with_value:
            skip_next = True
            continue
        if token.startswith("-"):
            continue
        return token
    return None


def _npm_parts(spec: str) -> tuple[str, str | None]:
    if spec.startswith("@"):
        slash = spec.find("/")
        version_separator = spec.rfind("@")
        if slash >= 0 and version_separator > slash:
            return spec[:version_separator], spec[version_separator + 1 :] or None
        return spec, None
    if "@" in spec:
        artifact, version = spec.rsplit("@", 1)
        return artifact, version or None
    return spec, None


def _npm_reference(spec: str) -> ArtifactReference:
    artifact, version = _npm_parts(spec)
    if version is None:
        status = PinStatus.UNPINNED
    elif _EXACT_VERSION.fullmatch(version):
        status = PinStatus.EXACT_PINNED
    elif _RANGE_MARKERS.search(version):
        status = PinStatus.RANGE
    else:
        status = PinStatus.TAG_PINNED
    return ArtifactReference("npm", artifact, version, status, spec)


def _uv_reference(spec: str) -> ArtifactReference:
    if "==" in spec:
        artifact, version = spec.split("==", 1)
        status = PinStatus.EXACT_PINNED if _EXACT_VERSION.fullmatch(version) else PinStatus.RANGE
    elif any(marker in spec for marker in (">=", "<=", "~=", "!=", ">", "<")):
        artifact = re.split(r"[<>=!~]", spec, maxsplit=1)[0]
        version = spec[len(artifact) :]
        status = PinStatus.RANGE
    else:
        artifact, version = spec, None
        status = PinStatus.UNPINNED
    return ArtifactReference("uv", artifact, version, status, spec)


def _docker_reference(args: tuple[str, ...]) -> ArtifactReference | None:
    try:
        start = args.index("run") + 1
    except ValueError:
        start = 0
    spec = _first_package_argument(args[start:], options_with_value=_DOCKER_OPTIONS_WITH_VALUE)
    if not spec:
        return None
    if "@sha256:" in spec:
        artifact, digest = spec.rsplit("@sha256:", 1)
        status = (
            PinStatus.DIGEST_PINNED if re.fullmatch(r"[0-9a-fA-F]{64}", digest) else PinStatus.RANGE
        )
        version = f"sha256:{digest}"
    else:
        slash = spec.rfind("/")
        colon = spec.rfind(":")
        if colon > slash:
            artifact, version = spec[:colon], spec[colon + 1 :]
            status = PinStatus.TAG_PINNED
        else:
            artifact, version = spec, None
            status = PinStatus.UNPINNED
    return ArtifactReference("docker", artifact, version, status, spec)


def launcher_artifacts(
    command: str | None,
    args: tuple[str, ...],
) -> tuple[ArtifactReference, ...]:
    name = _command_name(command)
    if name in {"npx", "npm"}:
        spec = _first_package_argument(args)
        return (_npm_reference(spec),) if spec else ()
    if name in {"uvx", "uv"}:
        if "--from" in args:
            index = args.index("--from")
            spec = args[index + 1] if index + 1 < len(args) else None
        else:
            spec = _first_package_argument(args)
        return (_uv_reference(spec),) if spec else ()
    if name in {"docker", "podman"}:
        reference = _docker_reference(args)
        return (reference,) if reference else ()
    return ()
