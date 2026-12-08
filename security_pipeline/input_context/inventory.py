"""Stable file, dependency, endpoint, role, and entry-point inventory."""

from __future__ import annotations

import json
import mimetypes
import re
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from packaging.requirements import InvalidRequirement, Requirement

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.input_context.hashing import file_sha256
from agentshield.agentguard.security_pipeline.input_context.models import (
    AssetInventory,
    AssetKind,
    DependencyAsset,
    EntryPoint,
    EntryPointKind,
    ExternalAsset,
    FileAsset,
    FileRole,
    ResolvedInput,
)
from agentshield.agentguard.security_pipeline.input_context.safety import (
    executable_bit,
    host_filesystem_path,
    path_within_root,
)

_LANGUAGES = {
    ".py": "python",
    ".pyi": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".jsx": "javascript",
    ".sh": "shell",
    ".bash": "shell",
    ".ps1": "powershell",
    ".go": "go",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
    ".ini": "configuration",
    ".cfg": "configuration",
    ".md": "markdown",
    ".txt": "text",
}
_DEPENDENCY_FILES = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.mod",
    "go.sum",
}
_LOCK_FILES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
}
_DOC_NAMES = {"readme", "license", "changelog", "contributing"}
_INSTALL_NAMES = {
    "install.sh",
    "setup.py",
    "setup.sh",
    "bootstrap.sh",
    "postinstall.sh",
    "preinstall.sh",
}
_PRODUCTION_NAMES = {
    "main.py",
    "server.py",
    "app.py",
    "index.js",
    "index.ts",
    "server.js",
    "server.ts",
}
_URL = re.compile(r"https?://[^\s'\"`<>)\]}]+")


def _role(relative_path: str) -> FileRole:
    path = Path(relative_path)
    name = path.name.casefold()
    stem = path.stem.casefold()
    parts = {part.casefold() for part in path.parts}
    if name == "skill.md":
        return FileRole.MANIFEST
    if (
        name in _INSTALL_NAMES
        or "hooks" in parts
        or name == "hooks.json"
        or name == "settings.json"
        and bool({".claude", ".codex"}.intersection(parts))
    ):
        return FileRole.INSTALL_OR_HOOK
    if "test" in parts or "tests" in parts or name.startswith("test_") or name.endswith("_test.py"):
        return FileRole.TEST
    if "example" in parts or "examples" in parts or "sample" in parts or "samples" in parts:
        return FileRole.EXAMPLE
    if stem in _DOC_NAMES or path.suffix.casefold() == ".md":
        return FileRole.DOCUMENTATION
    if name in _PRODUCTION_NAMES or "src" in parts and name in {"cli.py", "__main__.py"}:
        return FileRole.PRODUCTION_ENTRY
    if name in _DEPENDENCY_FILES or path.suffix.casefold() in {
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
    }:
        return FileRole.CONFIGURATION
    if path.suffix.casefold() in _LANGUAGES:
        return FileRole.SOURCE
    return FileRole.OTHER


def _kind(relative_path: str, role: FileRole) -> AssetKind:
    name = Path(relative_path).name.casefold()
    suffix = Path(relative_path).suffix.casefold()
    if name in _LOCK_FILES:
        return AssetKind.LOCK_FILE
    if name in _DEPENDENCY_FILES:
        return AssetKind.DEPENDENCY_MANIFEST
    if name.casefold() == "dockerfile":
        return AssetKind.CONTAINER_BUILD
    if suffix in {".sh", ".bash", ".ps1", ".bat", ".cmd"}:
        return AssetKind.SCRIPT
    if role in {FileRole.DOCUMENTATION, FileRole.MANIFEST}:
        return AssetKind.DOCUMENT
    if role is FileRole.CONFIGURATION:
        return AssetKind.CONFIGURATION
    if role in {FileRole.SOURCE, FileRole.PRODUCTION_ENTRY, FileRole.TEST, FileRole.EXAMPLE}:
        return AssetKind.SOURCE
    return AssetKind.OTHER


def _language(path: Path) -> str:
    if path.name.casefold() == "dockerfile":
        return "dockerfile"
    return _LANGUAGES.get(path.suffix.casefold(), "unknown")


def _direct_dependency_name(value: str) -> str:
    parsed = urlparse(value.removeprefix("git+"))
    fragment = parse_qs(parsed.fragment)
    if fragment.get("egg"):
        return fragment["egg"][0]
    stem = Path(parsed.path.rstrip("/")).name.removesuffix(".git")
    return stem or "direct-artifact"


def _requirement_asset(
    raw: str,
    source: str,
    scope: str = "runtime",
    *,
    source_line: int | None = None,
) -> DependencyAsset | None:
    value = raw.strip()
    if not value or value.startswith("#"):
        return None
    if value.startswith("-") and not value.startswith(("-e ", "--editable ")):
        return None
    value = re.sub(r"^(?:-e|--editable)\s+", "", value)
    if value.startswith(("git+", "http://", "https://")):
        return DependencyAsset(
            ecosystem="python",
            name=_direct_dependency_name(value),
            source_file=source,
            scope=scope,
            source_line=source_line,
            requested_source=value,
            direct=True,
        )
    try:
        requirement = Requirement(value)
    except InvalidRequirement:
        return None
    spec = str(requirement.specifier) or None
    return DependencyAsset(
        ecosystem="python",
        name=requirement.name,
        version_spec=spec,
        source_file=source,
        scope=scope,
        source_line=source_line,
        requested_source=requirement.url,
        direct=requirement.url is not None,
    )


def _python_dependencies(path: Path, relative_path: str) -> list[DependencyAsset]:
    if path.name.casefold().startswith("requirements") and path.suffix.casefold() == ".txt":
        return [
            item
            for line_number, line in enumerate(
                path.read_text(encoding="utf-8", errors="replace").splitlines(), start=1
            )
            if (item := _requirement_asset(line, relative_path, source_line=line_number))
            is not None
        ]
    if path.name.casefold() != "pyproject.toml":
        return []
    try:
        payload = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    project = payload.get("project")
    if not isinstance(project, dict):
        return []
    result = [
        item
        for raw in project.get("dependencies", [])
        if isinstance(raw, str)
        if (item := _requirement_asset(raw, relative_path)) is not None
    ]
    optional = project.get("optional-dependencies", {})
    if isinstance(optional, dict):
        for group, requirements in optional.items():
            if not isinstance(requirements, list):
                continue
            result.extend(
                item
                for raw in requirements
                if isinstance(raw, str)
                if (item := _requirement_asset(raw, relative_path, f"optional:{group}")) is not None
            )
    return result


def _package_payload(path: Path) -> dict[str, Any]:
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return payload if isinstance(payload, dict) else {}


def _node_dependencies(path: Path, relative_path: str) -> list[DependencyAsset]:
    if path.name.casefold() != "package.json":
        return []
    payload = _package_payload(path)
    result: list[DependencyAsset] = []
    for key, scope in (
        ("dependencies", "runtime"),
        ("devDependencies", "development"),
        ("optionalDependencies", "optional"),
        ("peerDependencies", "peer"),
    ):
        dependencies = payload.get(key, {})
        if not isinstance(dependencies, dict):
            continue
        result.extend(
            DependencyAsset(
                ecosystem="npm",
                name=str(name),
                version_spec=str(version),
                source_file=relative_path,
                scope=scope,
                requested_source=(
                    str(version)
                    if str(version).startswith(("http://", "https://", "git+", "git://"))
                    else None
                ),
                direct=str(version).startswith(("http://", "https://", "git+", "git://")),
            )
            for name, version in dependencies.items()
        )
    return result


def _package_lock_dependencies(path: Path, relative_path: str) -> list[DependencyAsset]:
    if path.name.casefold() != "package-lock.json":
        return []
    payload = _package_payload(path)
    packages = payload.get("packages", {})
    if not isinstance(packages, dict):
        return []
    result: list[DependencyAsset] = []
    for package_path, record in packages.items():
        if not package_path or not isinstance(record, dict):
            continue
        marker = "node_modules/"
        if marker not in str(package_path):
            continue
        name = str(package_path).rsplit(marker, 1)[-1]
        version = record.get("version")
        resolved = record.get("resolved")
        integrity = record.get("integrity")
        result.append(
            DependencyAsset(
                ecosystem="npm",
                name=name,
                version_spec=f"=={version}" if version else None,
                resolved_version=str(version) if version else None,
                source_file=relative_path,
                scope=(
                    "development"
                    if record.get("dev") is True
                    else "optional"
                    if record.get("optional") is True
                    else "resolved"
                ),
                requested_source=str(resolved) if resolved else None,
                registry_url=(
                    f"{urlparse(str(resolved)).scheme}://{urlparse(str(resolved)).netloc}"
                    if resolved and urlparse(str(resolved)).netloc
                    else None
                ),
                integrity=str(integrity) if integrity else None,
                direct=False,
            )
        )
    return result


def _toml_lock_dependencies(path: Path, relative_path: str) -> list[DependencyAsset]:
    if path.name.casefold() not in {"uv.lock", "poetry.lock"}:
        return []
    try:
        payload = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    packages = payload.get("package", [])
    if not isinstance(packages, list):
        return []
    result: list[DependencyAsset] = []
    for record in packages:
        if not isinstance(record, dict) or not record.get("name"):
            continue
        source = record.get("source")
        source_value = ""
        if isinstance(source, dict):
            source_value = str(
                source.get("url") or source.get("git") or source.get("registry") or ""
            )
        result.append(
            DependencyAsset(
                ecosystem="python",
                name=str(record["name"]),
                version_spec=(f"=={record['version']}" if record.get("version") else None),
                resolved_version=str(record["version"]) if record.get("version") else None,
                source_file=relative_path,
                scope="resolved",
                requested_source=source_value or None,
                registry_url=source_value
                if source_value.startswith(("http://", "https://"))
                else None,
                direct=bool(
                    source_value and "registry" not in (source if isinstance(source, dict) else {})
                ),
            )
        )
    return result


def _lock_dependencies(path: Path, relative_path: str) -> list[DependencyAsset]:
    return [
        *_package_lock_dependencies(path, relative_path),
        *_toml_lock_dependencies(path, relative_path),
    ]


def _entry_points(
    root: Path, assets: list[FileAsset], package_files: list[tuple[Path, str]]
) -> list[EntryPoint]:
    result: list[EntryPoint] = []
    for asset in assets:
        if asset.role is FileRole.PRODUCTION_ENTRY:
            result.append(
                EntryPoint(
                    entry_id=stable_id("entry", asset.relative_path, "production"),
                    relative_path=asset.relative_path,
                    kind=EntryPointKind.PRODUCTION,
                )
            )
        elif asset.role is FileRole.INSTALL_OR_HOOK:
            kind = (
                EntryPointKind.HOOK
                if "hook" in asset.relative_path.casefold()
                or Path(asset.relative_path).name.casefold() in {"settings.json", "hooks.json"}
                else EntryPointKind.INSTALL
            )
            result.append(
                EntryPoint(
                    entry_id=stable_id("entry", asset.relative_path, kind),
                    relative_path=asset.relative_path,
                    kind=kind,
                    auto_triggered=True,
                )
            )
    for path, relative_path in package_files:
        scripts = _package_payload(path).get("scripts", {})
        if not isinstance(scripts, dict):
            continue
        for name, command in sorted(scripts.items()):
            if not isinstance(command, str):
                continue
            auto = name.casefold() in {"preinstall", "install", "postinstall", "prepare"}
            result.append(
                EntryPoint(
                    entry_id=stable_id("entry", relative_path, name),
                    relative_path=relative_path,
                    kind=EntryPointKind.PACKAGE_SCRIPT,
                    command=command,
                    auto_triggered=auto,
                )
            )
    return sorted(result, key=lambda item: (item.relative_path, item.kind, item.entry_id))


class InventoryBuilder:
    def build(self, resolved: ResolvedInput) -> AssetInventory:
        if resolved.isolated_root is None:
            raise ValueError("asset inventory requires a local resolved input")
        root = Path(resolved.isolated_root)
        assets: list[FileAsset] = []
        dependencies: list[DependencyAsset] = []
        external_assets: list[ExternalAsset] = []
        package_files: list[tuple[Path, str]] = []
        for candidate in sorted(
            root.rglob("*"), key=lambda item: item.relative_to(root).as_posix()
        ):
            if not candidate.is_file():
                continue
            relative_path = candidate.relative_to(root).as_posix()
            path = path_within_root(root, relative_path)
            filesystem_path = host_filesystem_path(path)
            role = _role(relative_path)
            mime_type = mimetypes.guess_type(filesystem_path.name)[0] or "application/octet-stream"
            assets.append(
                FileAsset(
                    relative_path=relative_path,
                    size=filesystem_path.stat().st_size,
                    content_hash=file_sha256(filesystem_path),
                    mime_type=mime_type,
                    asset_kind=_kind(relative_path, role),
                    language=_language(filesystem_path),
                    role=role,
                    executable=executable_bit(filesystem_path),
                )
            )
            dependencies.extend(_python_dependencies(filesystem_path, relative_path))
            dependencies.extend(_node_dependencies(filesystem_path, relative_path))
            dependencies.extend(_lock_dependencies(filesystem_path, relative_path))
            if filesystem_path.name.casefold() == "package.json":
                package_files.append((filesystem_path, relative_path))
            if filesystem_path.stat().st_size <= 2 * 1024 * 1024:
                text = filesystem_path.read_text(encoding="utf-8", errors="replace")
                external_assets.extend(
                    ExternalAsset(url=url, source_file=relative_path)
                    for url in sorted(set(_URL.findall(text)))
                )
        return AssetInventory(
            target_hash=resolved.target_hash,
            files=tuple(assets),
            dependencies=tuple(
                sorted(
                    dependencies,
                    key=lambda item: (
                        item.source_file,
                        item.ecosystem,
                        item.scope,
                        item.name.casefold(),
                    ),
                )
            ),
            external_assets=tuple(
                sorted(external_assets, key=lambda item: (item.source_file, item.url))
            ),
            entry_points=tuple(_entry_points(root, assets, package_files)),
        )
