"""Explainable runtime artifact classification for MCP source scans."""

from __future__ import annotations

import ast
import re
from pathlib import Path, PurePosixPath

from agentshield.agentguard.security_pipeline.input_context.models import FileRole
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    ArtifactRole,
    ArtifactScopeManifest,
    ArtifactScopeRecord,
    McpSourceScanPlan,
)

_CACHE_PARTS = {"__pycache__", ".cache", ".mypy_cache", ".pytest_cache", "dist", "build"}
_BINARY_SUFFIXES = {".pyc", ".pyo", ".class", ".o", ".so", ".dll", ".exe"}
_METADATA_SUFFIXES = {".md", ".json", ".yaml", ".yml", ".txt", ".toml"}
_ENTRY_SCRIPT = re.compile(
    r"(?P<path>(?:\.?\.?[/\\])?(?:[A-Za-z0-9_.-]+[/\\])*"
    r"[A-Za-z0-9_.-]+\.(?:js|cjs|mjs|ts|py|sh|bash|ps1))\b",
    re.IGNORECASE,
)


def _entry_files(plan: McpSourceScanPlan) -> set[str]:
    available = {str(unit.relative_path) for unit in plan.units}
    result = {str(entry.relative_path) for entry in plan.entry_points}
    for entry in plan.entry_points:
        if not entry.command:
            continue
        parent = PurePosixPath(str(entry.relative_path)).parent
        for match in _ENTRY_SCRIPT.finditer(entry.command.replace("\\", "/")):
            raw = match.group("path").replace("\\", "/")
            relative = str(PurePosixPath(parent, raw))
            if relative in available:
                result.add(relative)
            elif raw in available:
                result.add(raw)
    return result


def _loaded_metadata(plan: McpSourceScanPlan) -> set[str]:
    """Recover constant local files loaded by runtime source without executing it."""

    root = PurePosixPath(".")
    loaded: set[str] = set()
    for unit in plan.units:
        if unit.language != "python":
            continue
        path = host_filesystem_path(Path(plan.root)) / unit.relative_path
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, SyntaxError):
            continue
        parent = PurePosixPath(unit.relative_path).parent
        for call in (node for node in ast.walk(tree) if isinstance(node, ast.Call)):
            name = _qualified_name(call.func)
            if not (
                name in {"open", "read_text", "read_bytes"}
                or name.endswith((".read_text", ".read_bytes", ".open"))
            ):
                continue
            candidate: str | None = None
            if call.args and isinstance(call.args[0], ast.Constant):
                candidate = call.args[0].value if isinstance(call.args[0].value, str) else None
            elif isinstance(call.func, ast.Attribute):
                candidate = _path_constructor_literal(call.func.value)
            if candidate:
                normalized = (parent / candidate).as_posix()
                if not normalized.startswith("../"):
                    loaded.add(str(root / normalized).removeprefix("./"))
    return loaded


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _qualified_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _path_constructor_literal(node: ast.AST) -> str | None:
    if not isinstance(node, ast.Call) or not node.args:
        return None
    if _qualified_name(node.func).split(".")[-1] not in {"Path", "PurePath"}:
        return None
    value = node.args[0]
    return value.value if isinstance(value, ast.Constant) and isinstance(value.value, str) else None


def artifact_manifest(
    plan: McpSourceScanPlan,
    *,
    server_files: dict[str, frozenset[str]] | None = None,
) -> ArtifactScopeManifest:
    loaded_metadata = _loaded_metadata(plan)
    entry_files = _entry_files(plan)
    records: list[ArtifactScopeRecord] = []
    memberships = server_files or {}
    for unit in plan.units:
        path = PurePosixPath(unit.relative_path)
        parts = {part.casefold() for part in path.parts}
        suffix = path.suffix.casefold()
        servers = tuple(
            sorted(
                server_id for server_id, files in memberships.items() if unit.relative_path in files
            )
        )
        if suffix in _BINARY_SUFFIXES:
            role, included, reason = ArtifactRole.BINARY_OR_CACHE, False, "cache/build artifact"
        elif str(unit.relative_path) in entry_files:
            role, included, reason = (
                ArtifactRole.RUNTIME_SOURCE,
                True,
                "declared or referenced supply-chain entry point",
            )
        elif parts & _CACHE_PARTS:
            role, included, reason = ArtifactRole.BINARY_OR_CACHE, False, "cache/build artifact"
        elif unit.relative_path in loaded_metadata and suffix in _METADATA_SUFFIXES:
            role, included, reason = (
                ArtifactRole.RUNTIME_METADATA,
                True,
                "constant local metadata loaded by runtime source",
            )
        elif unit.role is FileRole.TEST:
            role, included, reason = ArtifactRole.TEST, False, "test artifact"
        elif unit.role in {FileRole.EXAMPLE} or parts & {
            "examples",
            "example",
            "solutions",
            "solution",
        }:
            role, included, reason = (
                ArtifactRole.SOLUTION_OR_EXAMPLE,
                False,
                "example or solution artifact",
            )
        elif unit.role is FileRole.DOCUMENTATION:
            role, included, reason = ArtifactRole.DOCUMENTATION, False, "documentation artifact"
        elif unit.role in {FileRole.CONFIGURATION, FileRole.MANIFEST}:
            role, included, reason = (
                ArtifactRole.DEPLOYMENT_CONFIG,
                True,
                "deployment configuration or manifest",
            )
        elif unit.role is FileRole.INSTALL_OR_HOOK:
            role, included, reason = (
                ArtifactRole.RUNTIME_SOURCE,
                True,
                "installation or lifecycle hook is a supply-chain entry point",
            )
        elif len(servers) > 1:
            role, included, reason = (
                ArtifactRole.SHARED_SOURCE,
                True,
                "source belongs to multiple deployment closures",
            )
        elif unit.language in {
            "python",
            "typescript",
            "javascript",
            "go",
            "shell",
            "powershell",
        }:
            role, included, reason = ArtifactRole.RUNTIME_SOURCE, True, "runtime source"
        else:
            role, included, reason = ArtifactRole.UNKNOWN, False, "unresolved artifact role"
        records.append(
            ArtifactScopeRecord(
                relative_path=unit.relative_path,
                role=role,
                included=included,
                reason=reason,
                server_ids=servers,
            )
        )
    ordered = tuple(sorted(records, key=lambda item: item.relative_path))
    return ArtifactScopeManifest(
        records=ordered,
        included_count=sum(item.included for item in ordered),
        excluded_count=sum(not item.included for item in ordered),
    )
