"""Read-only asset classification used by detection runners.

The classifier deliberately performs no imports of, or execution from, the
submitted artifact.  It only inspects archive names and bounded text snippets
so runners can describe an asset before sending it to AgentGuard.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

_TEXT_SUFFIXES = frozenset(
    {
        ".c",
        ".cc",
        ".cpp",
        ".go",
        ".h",
        ".hpp",
        ".java",
        ".js",
        ".json",
        ".jsx",
        ".mjs",
        ".md",
        ".py",
        ".rs",
        ".sh",
        ".toml",
        ".ts",
        ".tsx",
        ".txt",
        ".yaml",
        ".yml",
    }
)
_MAX_TEXT_BYTES = 256 * 1024
_MAX_TEXT_FILES = 96


@dataclass(frozen=True)
class AssetProfile:
    """A conservative, human-readable description of an uploaded asset."""

    asset_type: str
    runtimes: tuple[str, ...]
    protocols: tuple[str, ...]

    @property
    def languages(self) -> tuple[str, ...]:
        """Source implementation languages (kept separate from transport)."""

        return self.runtimes

    def as_dict(self) -> dict[str, object]:
        return {
            "asset_type": self.asset_type,
            "languages": list(self.languages),
            "runtimes": list(self.runtimes),
            "protocols": list(self.protocols),
        }


def _safe_text(raw: bytes) -> str:
    return raw[:_MAX_TEXT_BYTES].decode("utf-8", errors="replace")


def _runtime_candidates(names: Iterable[str]) -> tuple[str, ...]:
    names_lower = tuple(name.casefold() for name in names)
    source_candidates: list[str] = []
    if any(name.endswith("go.mod") or name.endswith(".go") for name in names_lower):
        source_candidates.append("go")
    if any(
        name.endswith(".py")
        for name in names_lower
    ):
        source_candidates.append("python")
    if any(
        name.endswith((".js", ".jsx", ".mjs", ".ts", ".tsx"))
        for name in names_lower
    ):
        source_candidates.append("node")
    if any(name.endswith((".rs", "cargo.toml")) for name in names_lower):
        source_candidates.append("rust")
    if any(name.endswith((".java", ".jar")) for name in names_lower):
        source_candidates.append("java")
    if any(name.endswith((".sh", ".bash")) for name in names_lower):
        source_candidates.append("shell")
    if source_candidates:
        return tuple(source_candidates)
    if any(name.endswith(("requirements.txt", "pyproject.toml", "setup.py")) for name in names_lower):
        return ("python",)
    if "package.json" in names_lower:
        return ("node",)
    if "go.mod" in names_lower:
        return ("go",)
    if any(name.endswith((".md", ".markdown")) for name in names_lower):
        return ("markdown",)
    return ("unknown",)


_MCP_MARKER = re.compile(
    r"(?:modelcontextprotocol|mcp[-_.]server|mcp\.server|fastmcp|"
    r"@mcp\.tool|mcp\.tool|mcp-go|stdio(?:server)?transport|"
    r"sse(?:server)?transport|streamablehttp(?:server)?transport|"
    r"mcp_base\.mcp_http|newsseserver|tools/list|jsonrpc.*initialize)",
    re.IGNORECASE | re.VERBOSE,
)

_PROTOCOL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "streamable_http",
        re.compile(
            r"streamable\s*[-_ ]?\s*http|streamablehttpservertransport|"
            r"streamable_http|mcp[-_]session[-_]id",
            re.IGNORECASE,
        ),
    ),
    (
        "sse",
        re.compile(
            r"\bsse(?:server)?transport\b|\bnewsseserver\b|\bserve\s*\(.*sse|"
            r"event[-_ ]?stream",
            re.IGNORECASE,
        ),
    ),
    (
        "websocket",
        re.compile(r"websocket|web[-_ ]?socket", re.IGNORECASE),
    ),
    (
        "stdio",
        re.compile(
            r"stdio(?:server)?transport|mcp\.server\.stdio|\bstdio_server\b|"
            r"\b(?:sys|process|os)\.stdin\b|\b(?:sys|process|os)\.stdout\b|"
            r"transport\s*[:=]\s*[\"']stdio[\"']",
            re.IGNORECASE,
        ),
    ),
    (
        "custom_http_jsonrpc",
        re.compile(
            r"\buvicorn\.run\s*\(|mcp_base\.mcp_http|"
            r"create_server\s*\(|@app\.(?:get|post)\s*\(\s*[\"']/mcp",
            re.IGNORECASE,
        ),
    ),
)


def _profile_from_files(
    files: Iterable[tuple[str, str]],
    *,
    declared_type: str | None,
) -> AssetProfile:
    materialized = tuple(files)
    names = tuple(name for name, _ in materialized)
    combined = "\n".join(text for _, text in materialized)

    has_skill_marker = any(Path(name).name.casefold() in {"skill.md", "skill.yaml", "skill.yml"} for name in names)
    has_mcp_marker = bool(_MCP_MARKER.search(combined)) or any(
        Path(name).name.casefold() in {"mcp.json", "mcp.yaml", "mcp.yml"} for name in names
    )
    asset_type = declared_type if declared_type in {"skill", "mcp"} else (
        "skill" if has_skill_marker and not has_mcp_marker else "mcp" if has_mcp_marker else "unknown"
    )

    protocols: list[str] = []
    if asset_type == "mcp":
        for protocol, pattern in _PROTOCOL_PATTERNS:
            match = pattern.search(combined)
            if match:
                protocols.append(protocol)
        if not protocols:
            protocols.append("unknown")

    return AssetProfile(
        asset_type=asset_type,
        runtimes=_runtime_candidates(names),
        protocols=tuple(protocols),
    )


def classify_zip_bytes(payload: bytes, *, declared_type: str | None = None) -> AssetProfile:
    """Classify a ZIP payload without extracting or executing it."""

    try:
        with zipfile.ZipFile(BytesIO(payload)) as archive:
            entries = [item for item in archive.infolist() if not item.is_dir()]
            files: list[tuple[str, str]] = []
            for item in entries:
                if len(files) >= _MAX_TEXT_FILES:
                    break
                name = item.filename
                if Path(name).suffix.casefold() not in _TEXT_SUFFIXES and Path(name).name.casefold() not in {
                    "go.mod",
                    "package.json",
                    "pyproject.toml",
                    "requirements.txt",
                }:
                    continue
                try:
                    files.append((name, _safe_text(archive.read(item))))
                except (OSError, RuntimeError, zipfile.BadZipFile):
                    continue
            profile = _profile_from_files(files, declared_type=declared_type)
            if not files and profile.asset_type == "unknown":
                return AssetProfile("unknown", ("unknown",), ("unknown",))
            return profile
    except (OSError, ValueError, zipfile.BadZipFile):
        return AssetProfile(
            declared_type if declared_type in {"skill", "mcp"} else "unknown",
            ("unknown",),
            ("unknown",) if declared_type == "mcp" else (),
        )


def classify_path(path: Path, *, declared_type: str | None = None) -> AssetProfile:
    """Classify a ZIP file or directory using bounded, read-only inspection."""

    if path.is_file():
        return classify_zip_bytes(path.read_bytes(), declared_type=declared_type)
    if not path.is_dir():
        return AssetProfile("unknown", ("unknown",), ())
    files: list[tuple[str, str]] = []
    for item in sorted(path.rglob("*")):
        if len(files) >= _MAX_TEXT_FILES or not item.is_file() or item.is_symlink():
            continue
        if item.suffix.casefold() not in _TEXT_SUFFIXES and item.name.casefold() not in {
            "go.mod",
            "package.json",
            "pyproject.toml",
            "requirements.txt",
        }:
            continue
        try:
            files.append((item.relative_to(path).as_posix(), _safe_text(item.read_bytes())))
        except OSError:
            continue
    return _profile_from_files(files, declared_type=declared_type)


def print_profile(profile: AssetProfile, *, prefix: str = "[asset]") -> None:
    """Print one stable preflight line suitable for CLI logs."""

    print(
        f"{prefix} type={profile.asset_type} "
        f"language={','.join(profile.languages)} "
        f"runtime={','.join(profile.runtimes)} "
        f"protocol={','.join(profile.protocols) or '-'}",
        flush=True,
    )
