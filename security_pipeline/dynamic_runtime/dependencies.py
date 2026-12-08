"""Container-only, fail-closed dependency preparation for dynamic MCP artifacts."""

from __future__ import annotations

import ast
import hashlib
import json
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
import zipfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import RuntimeArtifact
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import (
    DockerSandboxPolicy,
    StructuredEntrypoint,
)
from agentshield.agentguard.security_pipeline.input_context.hashing import (
    file_sha256,
    host_filesystem_path,
    stable_directory_hash,
)


class DependencyPreparationError(RuntimeError):
    def __init__(self, message: str, *, reason_code: str = "DEPENDENCY_PREPARATION_FAILED") -> None:
        self.reason_code = reason_code
        super().__init__(message)


DEPENDENCY_BUILDER_VERSION = "dependency-builder-2.4.2"
WHEEL_CACHE_POLICY_VERSION = "wheel-cache-1.0.0"
_DIAGNOSTIC_LIMIT = 8 * 1024
_GO_MODULE_RESOLUTION_ATTEMPTS = 3
_GO_TRANSIENT_NETWORK_MARKERS = (
    "unexpected eof",
    "connection reset",
    "connection refused",
    "tls handshake timeout",
    "i/o timeout",
    "temporary failure",
    "502 bad gateway",
    "503 service unavailable",
    "504 gateway timeout",
)
_MAX_INFERRED_PACKAGES = 32
_MAX_LOCAL_IMPORT_CANDIDATES = 64
_MAX_LOCAL_SEARCH_PATHS = 10_000
_MAX_PYTHON_IMPORT_FILES = 256
_MAX_PYTHON_IMPORT_DEPTH = 32
_MAX_PYTHON_SOURCE_BYTES = 2 * 1024 * 1024
_MAX_GO_SOURCE_FILES = 256
_PYTHON_IMPORT_ROOTS_FILE = "python-import-roots.json"


@dataclass(frozen=True)
class DependencyScope:
    runtime: str
    scope_root: Path
    manifest: Path | None
    lock: Path | None = None
    manifest_kind: str = "none"

    def identity(self, source_root: Path) -> dict[str, str | None]:
        root = source_root.resolve()

        def relative(path: Path | None) -> str | None:
            return path.resolve().relative_to(root).as_posix() if path is not None else None

        return {
            "builder_version": DEPENDENCY_BUILDER_VERSION,
            "scope_root": relative(self.scope_root) or ".",
            "manifest": relative(self.manifest),
            "manifest_kind": self.manifest_kind,
            "manifest_hash": (
                hashlib.sha256(self.manifest.read_bytes()).hexdigest()
                if self.manifest is not None
                else None
            ),
            "lock": relative(self.lock),
            "lock_hash": (
                hashlib.sha256(self.lock.read_bytes()).hexdigest()
                if self.lock is not None
                else None
            ),
        }


@dataclass(frozen=True)
class PythonImportClosure:
    local_files: tuple[Path, ...]
    external_modules: tuple[str, ...]
    import_roots: tuple[Path, ...]
    root_evidence: tuple[tuple[str, tuple[str, ...]], ...]
    complete: bool
    failure_reason: str | None = None


@dataclass(frozen=True)
class NodeImportClosure:
    local_files: tuple[Path, ...]
    external_packages: tuple[str, ...]
    complete: bool


_NODE_BUILTINS = {
    "assert",
    "buffer",
    "child_process",
    "cluster",
    "crypto",
    "dns",
    "events",
    "fs",
    "http",
    "https",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "querystring",
    "readline",
    "stream",
    "string_decoder",
    "timers",
    "tls",
    "tty",
    "url",
    "util",
    "v8",
    "vm",
    "worker_threads",
    "zlib",
}
_NODE_PACKAGE_PATTERN = re.compile(
    r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$",
    re.IGNORECASE,
)


def _entrypoint_ancestors(root: Path, entrypoint: str) -> tuple[Path, ...]:
    resolved_root = root.resolve()
    current = (resolved_root / entrypoint).resolve().parent
    current.relative_to(resolved_root)
    ancestors: list[Path] = []
    while True:
        ancestors.append(current)
        if current == resolved_root:
            return tuple(ancestors)
        current = current.parent


def _dependency_scope(
    root: Path,
    entrypoint: StructuredEntrypoint,
) -> DependencyScope:
    ancestors = _entrypoint_ancestors(root, entrypoint.entrypoint)
    if entrypoint.runtime == "go":
        for directory in ancestors:
            go_manifest = directory / "go.mod"
            if go_manifest.is_file():
                go_lock = directory / "go.sum"
                return DependencyScope(
                    runtime="go",
                    scope_root=directory,
                    manifest=go_manifest,
                    lock=go_lock if go_lock.is_file() else None,
                    manifest_kind="go_mod",
                )
        return DependencyScope(
            runtime="go",
            scope_root=ancestors[-1],
            manifest=None,
        )
    if entrypoint.runtime == "node":
        for directory in ancestors:
            manifest = directory / "package.json"
            if manifest.is_file():
                lock = next(
                    (
                        candidate
                        for candidate in (
                            directory / "package-lock.json",
                            directory / "npm-shrinkwrap.json",
                        )
                        if candidate.is_file()
                    ),
                    None,
                )
                return DependencyScope(
                    runtime="node",
                    scope_root=directory,
                    manifest=manifest,
                    lock=lock,
                    manifest_kind="package_json",
                )
        return DependencyScope(
            runtime="node",
            scope_root=ancestors[-1],
            manifest=None,
        )

    for directory in ancestors:
        requirements = next(
            (
                directory / name
                for name in (
                    "requirements.txt",
                    "requirements-prod.txt",
                    "requirements-production.txt",
                )
                if (directory / name).is_file()
            ),
            None,
        )
        if requirements is not None:
            return DependencyScope(
                runtime="python",
                scope_root=directory,
                manifest=requirements,
                manifest_kind="requirements",
            )
        pyproject = directory / "pyproject.toml"
        if pyproject.is_file():
            lock = next(
                (
                    candidate
                    for candidate in (directory / "uv.lock", directory / "poetry.lock")
                    if candidate.is_file()
                ),
                None,
            )
            return DependencyScope(
                runtime="python",
                scope_root=directory,
                manifest=pyproject,
                lock=lock,
                manifest_kind="pyproject",
            )
    return DependencyScope(
        runtime="python",
        scope_root=ancestors[-1],
        manifest=None,
    )


def _artifact_path(root: Path, path: Path) -> str:
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    return f"/artifact/{relative}" if relative else "/artifact"


def _trusted_index_arguments(index_url: str | None) -> tuple[str, ...]:
    """Trust plain HTTP only when it is the explicitly configured index."""
    if not index_url:
        return ()
    parsed = urlsplit(index_url)
    if parsed.scheme != "http" or not parsed.hostname:
        return ()
    return ("--trusted-host", parsed.hostname)


def _environment_fidelity(
    scope: DependencyScope,
    *,
    inferred_external_modules: tuple[str, ...] = (),
) -> str:
    if scope.manifest is None:
        return "import_inferred_verified" if inferred_external_modules else "self_contained"
    if scope.runtime == "go":
        return "locked" if scope.lock is not None else "range_resolved"
    if scope.runtime == "node":
        return "locked" if scope.lock is not None else "range_resolved"
    if scope.manifest_kind == "pyproject":
        return "locked" if scope.lock is not None else "range_resolved"
    return "hash_locked" if _python_requirements_are_frozen(scope.manifest) else "range_resolved"


def _go_external_modules(scope_root: Path) -> tuple[str, ...]:
    """Collect bounded, source-declared external Go imports without invoking tooling."""

    imports: set[str] = set()
    files = tuple(
        path
        for path in sorted(scope_root.rglob("*.go"))
        if not {"vendor", ".agentguard"}.intersection(path.relative_to(scope_root).parts)
    )[:_MAX_GO_SOURCE_FILES]
    for path in files:
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        blocks = re.findall(r"(?ms)\bimport\s*\((.*?)\)", content)
        literals = [item for block in blocks for item in re.findall(r'"([^"\r\n]+)"', block)]
        literals.extend(
            re.findall(r'(?m)^\s*import\s+(?:[._A-Za-z]\w*\s+)?"([^"\r\n]+)"', content)
        )
        for module in literals:
            first = module.partition("/")[0]
            if "." in first:
                imports.add(module)
    return tuple(sorted(imports))


def _run(command: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[str]:
    container_name = (
        command[command.index("--name") + 1]
        if command[:2] == ["docker", "run"] and "--name" in command
        else None
    )
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        completed = subprocess.CompletedProcess(
            command,
            124,
            "",
            "dependency command timed out",
        )
    if container_name is not None and not _remove_dependency_container(container_name):
        return subprocess.CompletedProcess(
            command,
            completed.returncode or 125,
            completed.stdout,
            f"{completed.stderr}\ndependency container cleanup did not complete".strip(),
        )
    return completed


def _bounded_diagnostic(completed: subprocess.CompletedProcess[str]) -> str:
    """Keep useful process context without retaining an unbounded installer log."""

    def bounded(value: str) -> str:
        value = re.sub(
            r"(?i)(token|password|secret|authorization)([=: ]+)[^\s]+",
            r"\1\2[REDACTED]",
            value,
        )
        if len(value) <= _DIAGNOSTIC_LIMIT:
            return value
        half = _DIAGNOSTIC_LIMIT // 2
        return value[:half] + "\n...[truncated]...\n" + value[-half:]

    stdout = bounded(completed.stdout.strip())
    stderr = bounded(completed.stderr.strip())
    # Installer progress is normally written to stdout, while the actionable
    # resolver/installation error is written to stderr.  Put stderr first so
    # outer log collectors that impose their own limit retain the root cause.
    return (
        f"exit_code={completed.returncode}; stderr={stderr or '<empty>'}; "
        f"stdout={stdout or '<empty>'}"
    )


def _dependency_failure_code(completed: subprocess.CompletedProcess[str], *, stage: str) -> str:
    rendered = f"{completed.stdout}\n{completed.stderr}".casefold()
    if "unable to find image" in rendered or "pull access denied" in rendered:
        return "RUNTIME_IMAGE_MISSING"
    if "cleanup did not complete" in rendered:
        return "CLEANUP_TIMEOUT"
    if completed.returncode == 124 or "timed out" in rendered or "readtimeout" in rendered:
        return "NETWORK_TIMEOUT" if stage == "download" else "DEPENDENCY_TIMEOUT"
    if "out of memory" in rendered or "oomkilled" in rendered:
        return "CONTAINER_OOM"
    if "no space left on device" in rendered:
        return "TMPFS_EXHAUSTED" if "/tmp" in rendered else "DEPENDENCY_STORAGE_EXHAUSTED"
    if stage == "build" and any(
        marker in rendered
        for marker in (
            "syntax error:",
            "expected 'package'",
            "expected declaration",
        )
    ):
        return "SOURCE_SYNTAX_INVALID"
    if stage == "download" and any(
        marker in rendered
        for marker in (
            "no matching distribution",
            "could not find a version",
            "not a supported wheel",
        )
    ):
        return "WHEEL_UNAVAILABLE"
    return "OFFLINE_INSTALL_FAILED" if stage == "install" else "DEPENDENCY_RESOLUTION_INCOMPLETE"


def _go_resolution_retryable(completed: subprocess.CompletedProcess[str]) -> bool:
    """Retry only transient module-proxy failures, never resolver or source errors."""

    if completed.returncode == 0:
        return False
    rendered = f"{completed.stdout}\n{completed.stderr}".casefold()
    return any(marker in rendered for marker in _GO_TRANSIENT_NETWORK_MARKERS)


def _remove_dependency_container(name: str, *, timeout_seconds: float = 20.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    while True:
        remaining = max(0.1, deadline - time.monotonic())
        call_timeout = min(5.0, remaining)
        try:
            subprocess.run(
                ("docker", "rm", "--force", name),
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=call_timeout,
            )
            inspected = subprocess.run(
                ("docker", "container", "inspect", name),
                check=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=call_timeout,
            )
            if inspected.returncode != 0:
                return True
        except subprocess.TimeoutExpired:
            pass
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.1)


def _python_requirements_are_frozen(path: Path) -> bool:
    logical_lines: list[str] = []
    pending = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pending = f"{pending} {line}".strip()
        if pending.endswith("\\"):
            pending = pending[:-1].strip()
            continue
        logical_lines.append(pending)
        pending = ""
    if pending:
        logical_lines.append(pending)
    return bool(logical_lines) and all(
        "==" in line
        and "--hash=sha256:" in line
        and not any(token in line.casefold() for token in ("git+", "http://", "https://", "-e "))
        for line in logical_lines
    )


def _logical_requirements(path: Path) -> tuple[str, ...]:
    logical_lines: list[str] = []
    pending = ""
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        pending = f"{pending} {line}".strip()
        if pending.endswith("\\"):
            pending = pending[:-1].strip()
            continue
        logical_lines.append(pending)
        pending = ""
    if pending:
        logical_lines.append(pending)
    return tuple(logical_lines)


def _requirements_are_resolvable(path: Path) -> bool:
    lines = _logical_requirements(path)
    if not lines:
        return False
    for line in lines:
        if line.startswith("-") or any(
            token in line.casefold()
            for token in ("git+", "http://", "https://", " @ ", "file:", "../", "-e ")
        ):
            return False
        try:
            requirement = Requirement(line)
        except InvalidRequirement:
            return False
        if requirement.url:
            return False
    return True


def _path_is_safe_source(root: Path, path: Path) -> bool:
    resolved_root = root.resolve()
    try:
        path.resolve().relative_to(resolved_root)
    except (OSError, ValueError):
        return False
    current = path
    while current != resolved_root:
        if current.is_symlink():
            return False
        current = current.parent
    return True


def _dockerfile_copy_roots(root: Path) -> dict[Path, set[str]]:
    """Read declarative COPY sources without executing any uploaded build instruction."""
    resolved_root = root.resolve()
    roots: dict[Path, set[str]] = {}
    dockerfiles = tuple(
        path
        for path in sorted(resolved_root.rglob("Dockerfile"))
        if _path_is_safe_source(resolved_root, path)
    )[:16]
    for dockerfile in dockerfiles:
        try:
            if dockerfile.stat().st_size > 256_000:
                continue
            physical = dockerfile.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeError):
            continue
        logical: list[str] = []
        pending = ""
        for raw in physical:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            pending = f"{pending} {stripped}".strip()
            if pending.endswith("\\"):
                pending = pending[:-1].strip()
                continue
            logical.append(pending)
            pending = ""
        if pending:
            logical.append(pending)
        for line in logical:
            match = re.match(r"(?i)^COPY\s+(.+)$", line)
            if match is None:
                continue
            payload = match.group(1).strip()
            sources: tuple[str, ...] = ()
            if payload.startswith("["):
                try:
                    values = json.loads(payload)
                except json.JSONDecodeError:
                    continue
                if (
                    isinstance(values, list)
                    and len(values) >= 2
                    and all(isinstance(item, str) for item in values)
                ):
                    sources = tuple(values[:-1])
            else:
                try:
                    tokens = tuple(
                        item for item in shlex.split(payload) if not item.startswith("--")
                    )
                except ValueError:
                    continue
                if len(tokens) >= 2:
                    sources = tokens[:-1]
            for source in sources:
                if any(marker in source for marker in ("*", "?", "$", "\x00")):
                    continue
                candidate = (dockerfile.parent / source).resolve()
                if not candidate.exists() or not _path_is_safe_source(resolved_root, candidate):
                    continue
                import_root = (
                    candidate.parent if (candidate / "__init__.py").is_file() else candidate
                )
                if not import_root.is_dir() or not _path_is_safe_source(resolved_root, import_root):
                    continue
                relative_dockerfile = dockerfile.relative_to(resolved_root).as_posix()
                relative_source = candidate.relative_to(resolved_root).as_posix()
                roots.setdefault(import_root, set()).add(
                    f"dockerfile_copy:{relative_dockerfile}:{relative_source}"
                )
    return roots


def _local_import_candidates(root: Path, top_level: str) -> tuple[Path, ...]:
    resolved_root = root.resolve()
    candidates: set[Path] = set()
    ignored = {
        ".agentguard",
        ".git",
        ".venv",
        "__pycache__",
        "node_modules",
        "site-packages",
    }
    searched = 0
    for package in resolved_root.rglob(top_level):
        searched += 1
        if searched > _MAX_LOCAL_SEARCH_PATHS:
            break
        if len(candidates) >= _MAX_LOCAL_IMPORT_CANDIDATES:
            break
        try:
            relative = package.relative_to(resolved_root)
        except ValueError:
            continue
        if ignored.intersection(relative.parts) or not package.is_dir():
            continue
        if not (package / "__init__.py").is_file():
            continue
        import_root = package.parent
        if _path_is_safe_source(resolved_root, package) and _path_is_safe_source(
            resolved_root, import_root
        ):
            candidates.add(import_root)
    for module_file in resolved_root.rglob(f"{top_level}.py"):
        searched += 1
        if searched > _MAX_LOCAL_SEARCH_PATHS:
            break
        if len(candidates) >= _MAX_LOCAL_IMPORT_CANDIDATES:
            break
        try:
            relative = module_file.relative_to(resolved_root)
        except ValueError:
            continue
        if ignored.intersection(relative.parts):
            continue
        if _path_is_safe_source(resolved_root, module_file):
            candidates.add(module_file.parent)
    return tuple(sorted(candidates))


def _local_import_hints_exist(root: Path, top_level: str) -> bool:
    ignored = {".agentguard", ".git", ".venv", "node_modules", "site-packages"}
    for index, candidate in enumerate(root.resolve().rglob(top_level), start=1):
        if index > _MAX_LOCAL_SEARCH_PATHS:
            return True
        try:
            relative = candidate.relative_to(root.resolve())
        except ValueError:
            continue
        if ignored.intersection(relative.parts):
            continue
        if candidate.is_dir() or candidate.with_suffix(".py").is_file():
            return True
    return False


def _resolve_local_module(
    root: Path,
    base: Path,
    module: str,
    import_roots: tuple[Path, ...],
) -> Path | None:
    relative = Path(*module.split("."))
    for parent in dict.fromkeys((base, *import_roots, root.resolve())):
        module_file = parent / relative.with_suffix(".py")
        package_file = parent / relative / "__init__.py"
        if module_file.is_file() and _path_is_safe_source(root, module_file):
            return module_file
        if package_file.is_file() and _path_is_safe_source(root, package_file):
            return package_file
    return None


def _optional_guarded_imports(tree: ast.AST) -> set[int]:
    """Find imports whose absence is explicitly handled without later use.

    This is deliberately conservative: only a try body with an import-error-capable
    handler, no re-raise, and no use of the imported binding outside that try is
    considered optional.
    """

    optional: set[int] = set()
    for guarded in (node for node in ast.walk(tree) if isinstance(node, ast.Try)):
        catches_import_failure = False
        for handler in guarded.handlers:
            if handler.type is None:
                catches_import_failure = True
                break
            names: set[str] = set()
            if isinstance(handler.type, ast.Name):
                names.add(handler.type.id)
            elif isinstance(handler.type, ast.Tuple):
                names.update(item.id for item in handler.type.elts if isinstance(item, ast.Name))
            if names.intersection(
                {"ImportError", "ModuleNotFoundError", "Exception", "BaseException"}
            ):
                catches_import_failure = True
                break
        if not catches_import_failure or any(
            isinstance(item, ast.Raise)
            for handler in guarded.handlers
            for item in ast.walk(handler)
        ):
            continue
        imports = tuple(
            item
            for statement in guarded.body
            for item in ast.walk(statement)
            if isinstance(item, ast.Import | ast.ImportFrom)
        )
        bound_names: set[str] = set()
        for imported in imports:
            if isinstance(imported, ast.Import):
                bound_names.update(
                    alias.asname or alias.name.split(".", 1)[0] for alias in imported.names
                )
            else:
                bound_names.update(alias.asname or alias.name for alias in imported.names)
        guarded_ids = {id(item) for item in ast.walk(guarded)}
        used_outside = any(
            isinstance(item, ast.Name)
            and isinstance(item.ctx, ast.Load)
            and item.id in bound_names
            and id(item) not in guarded_ids
            for item in ast.walk(tree)
        )
        if not used_outside:
            optional.update(id(item) for item in imports)
    return optional


def _python_import_closure(root: Path, entrypoint: str) -> PythonImportClosure:
    resolved_root = root.resolve()
    docker_roots = _dockerfile_copy_roots(resolved_root)
    import_roots: list[Path] = list(docker_roots)
    root_evidence: dict[Path, set[str]] = {
        path: set(evidence) for path, evidence in docker_roots.items()
    }
    pending = [(resolved_root / entrypoint, 0)]
    visited: set[Path] = set()
    external: set[str] = set()
    complete = True
    failure_reason: str | None = None
    while pending:
        path, depth = pending.pop()
        path = path.resolve()
        if path in visited or not path.is_file():
            continue
        if (
            depth > _MAX_PYTHON_IMPORT_DEPTH
            or len(visited) >= _MAX_PYTHON_IMPORT_FILES
            or path.stat().st_size > _MAX_PYTHON_SOURCE_BYTES
        ):
            complete = False
            failure_reason = failure_reason or "DEPENDENCY_RESOLUTION_INCOMPLETE"
            continue
        if not _path_is_safe_source(resolved_root, path):
            complete = False
            failure_reason = failure_reason or "LOCAL_IMPORT_ROOT_UNRESOLVED"
            continue
        visited.add(path)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            complete = False
            continue
        unreachable: set[int] = set()
        for conditional in (node for node in ast.walk(tree) if isinstance(node, ast.If)):
            if isinstance(conditional.test, ast.Constant) and isinstance(
                conditional.test.value, bool
            ):
                inactive = conditional.orelse if conditional.test.value else conditional.body
                for statement in inactive:
                    unreachable.update(id(item) for item in ast.walk(statement))
        optional_imports = _optional_guarded_imports(tree)
        for node in ast.walk(tree):
            if id(node) in unreachable or id(node) in optional_imports:
                continue
            if isinstance(node, ast.Import):
                names = tuple(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                names = (node.module,) if node.module else ()
            else:
                continue
            for name in names:
                top_level = name.split(".", 1)[0]
                if top_level in sys.stdlib_module_names:
                    continue
                local = _resolve_local_module(
                    resolved_root,
                    path.parent,
                    name,
                    tuple(import_roots),
                )
                if local is not None:
                    candidates = _local_import_candidates(resolved_root, top_level)
                    if len(candidates) == 1:
                        discovered = candidates[0]
                        relative = discovered.relative_to(resolved_root).as_posix() or "."
                        root_evidence.setdefault(discovered, set()).add(
                            f"unique_local_package:{top_level}:{relative}"
                        )
                if local is None:
                    candidates = _local_import_candidates(resolved_root, top_level)
                    if len(candidates) == 1:
                        discovered = candidates[0]
                        if discovered not in import_roots:
                            import_roots.append(discovered)
                        relative = discovered.relative_to(resolved_root).as_posix() or "."
                        root_evidence.setdefault(discovered, set()).add(
                            f"unique_local_package:{top_level}:{relative}"
                        )
                        local = _resolve_local_module(
                            resolved_root,
                            path.parent,
                            name,
                            tuple(import_roots),
                        )
                    elif len(candidates) > 1:
                        complete = False
                        failure_reason = "LOCAL_IMPORT_ROOT_AMBIGUOUS"
                        continue
                if local is None:
                    if _local_import_hints_exist(resolved_root, top_level):
                        complete = False
                        failure_reason = failure_reason or "LOCAL_IMPORT_ROOT_UNRESOLVED"
                        continue
                    if (
                        top_level.isidentifier()
                        and not top_level.startswith("_")
                        and len(top_level) <= 128
                    ):
                        external.add(top_level)
                    else:
                        complete = False
                    continue
                pending.append((local, depth + 1))
    return PythonImportClosure(
        local_files=tuple(sorted(visited)),
        external_modules=tuple(sorted(external)),
        import_roots=tuple(import_roots),
        root_evidence=tuple(
            (
                path.relative_to(resolved_root).as_posix() or ".",
                tuple(sorted(evidence)),
            )
            for path, evidence in sorted(root_evidence.items())
        ),
        complete=complete,
        failure_reason=failure_reason,
    )


def _python_import_identity(root: Path, closure: PythonImportClosure) -> dict[str, object]:
    resolved_root = root.resolve()
    return {
        "roots": tuple(
            path.relative_to(resolved_root).as_posix() or "." for path in closure.import_roots
        ),
        "root_evidence": closure.root_evidence,
        "local_files": tuple(
            path.relative_to(resolved_root).as_posix() for path in closure.local_files
        ),
        "external_modules": closure.external_modules,
        "complete": closure.complete,
        "failure_reason": closure.failure_reason,
    }


def _python_compatibility_requirements(
    closure: PythonImportClosure,
) -> tuple[str, ...]:
    """Constrain dependencies whose declared range spans an incompatible API break."""
    for path in closure.local_files:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules = tuple(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules = (node.module,) if node.module else ()
            else:
                continue
            if any(
                module == "mcp.server.fastmcp"
                or module.startswith("mcp.server.fastmcp.")
                for module in modules
            ):
                # mcp 2 deliberately raises ModuleNotFoundError from this legacy
                # compatibility module.  A broad v1-era declaration such as
                # ``mcp>=0.5`` therefore needs an upper bound to remain runnable.
                return ("mcp<2",)
    return ()


def _write_python_import_roots(root: Path, closure: PythonImportClosure) -> None:
    metadata_root = root / ".agentguard"
    metadata_root.mkdir(parents=True, exist_ok=True)
    (metadata_root / _PYTHON_IMPORT_ROOTS_FILE).write_text(
        json.dumps(
            _python_import_identity(root, closure),
            sort_keys=True,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )


def python_runtime_environment(root: Path) -> str:
    """Return a container PYTHONPATH with uploaded local roots before installed wheels."""
    metadata = root / ".agentguard" / _PYTHON_IMPORT_ROOTS_FILE
    relative_roots: list[str] = []
    try:
        payload = json.loads(metadata.read_text(encoding="utf-8"))
        configured = payload.get("roots", ())
        if isinstance(configured, list):
            for item in configured:
                if not isinstance(item, str) or item in {"", "."}:
                    continue
                candidate = (root / item).resolve()
                candidate.relative_to(root.resolve())
                if candidate.is_dir() and _path_is_safe_source(root, candidate):
                    relative_roots.append(item)
    except (OSError, UnicodeError, json.JSONDecodeError, AttributeError, ValueError):
        relative_roots = []
    container_roots = [f"/workspace/{item}" for item in dict.fromkeys(relative_roots)]
    return ":".join(
        (*container_roots, "/workspace", "/opt/agentguard-deps/site-packages")
    )


def _python_entrypoint_is_self_contained(root: Path, entrypoint: str) -> bool:
    closure = _python_import_closure(root, entrypoint)
    return closure.complete and not closure.external_modules


def _node_local_module(path: Path, specifier: str) -> Path | None:
    candidate = (path.parent / specifier).resolve()
    for resolved in (
        candidate,
        candidate.with_suffix(".js"),
        candidate.with_suffix(".mjs"),
        candidate.with_suffix(".cjs"),
        candidate / "index.js",
        candidate / "index.mjs",
        candidate / "index.cjs",
    ):
        if resolved.is_file():
            return resolved
    return None


def _node_import_closure(root: Path, entrypoint: str) -> NodeImportClosure:
    resolved_root = root.resolve()
    pending = [(resolved_root / entrypoint).resolve()]
    visited: set[Path] = set()
    external: set[str] = set()
    complete = True
    pattern = re.compile(
        r"(?:\bfrom\s*|\brequire\s*\(\s*|\bimport\s*\(\s*|\bimport\s*)"
        r"['\"]([^'\"\r\n]+)['\"]"
    )
    while pending:
        path = pending.pop()
        if path in visited or not path.is_file():
            continue
        try:
            path.relative_to(resolved_root)
            content = path.read_text(encoding="utf-8")
        except (ValueError, OSError, UnicodeError):
            complete = False
            continue
        visited.add(path)
        for specifier in pattern.findall(content):
            if specifier.startswith((".", "/")):
                local = _node_local_module(path, specifier)
                if local is None:
                    complete = False
                else:
                    pending.append(local)
                continue
            normalized = specifier.removeprefix("node:")
            if normalized in _NODE_BUILTINS:
                continue
            parts = normalized.split("/")
            package = "/".join(parts[:2]) if normalized.startswith("@") else parts[0]
            if _NODE_PACKAGE_PATTERN.fullmatch(package):
                external.add(package)
            else:
                complete = False
    return NodeImportClosure(
        local_files=tuple(sorted(visited)),
        external_packages=tuple(sorted(external)),
        complete=complete,
    )


def _pyproject_requirements(path: Path) -> tuple[str, ...]:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return ()
    project = document.get("project")
    if not isinstance(project, dict):
        return ()
    dependencies = project.get("dependencies", ())
    if not isinstance(dependencies, list):
        return ()
    results: list[str] = []
    for item in dependencies:
        if not isinstance(item, str):
            return ()
        try:
            requirement = Requirement(item)
        except InvalidRequirement:
            return ()
        if requirement.url:
            return ()
        results.append(item)
    return tuple(results)


def _lock_requirements(path: Path) -> tuple[str, ...]:
    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        return ()
    packages = document.get("package")
    if not isinstance(packages, list):
        return ()
    requirements: set[str] = set()
    for package in packages:
        if not isinstance(package, dict):
            return ()
        name = package.get("name")
        version = package.get("version")
        source = package.get("source")
        if not isinstance(name, str) or not isinstance(version, str):
            continue
        if isinstance(source, dict) and not any(
            key in source for key in ("registry", "legacy", "url")
        ):
            continue
        try:
            requirement = Requirement(f"{name}=={version}")
        except InvalidRequirement:
            return ()
        requirements.add(str(requirement))
    return tuple(sorted(requirements))


def _write_generated_requirements(
    destination: Path,
    requirements: tuple[str, ...],
    *,
    filename: str,
) -> Path:
    generated = destination / ".agentguard" / filename
    generated.parent.mkdir(parents=True, exist_ok=True)
    generated.write_text("".join(f"{item}\n" for item in requirements), encoding="utf-8")
    return generated


def _wheel_top_levels(path: Path) -> set[str]:
    try:
        with zipfile.ZipFile(path) as archive:
            results: set[str] = set()
            for name in archive.namelist():
                normalized = name.replace("\\", "/")
                if normalized.startswith((".", "/")) or "/" not in normalized:
                    if normalized.endswith(".py") and "/" not in normalized:
                        results.add(Path(normalized).stem)
                    continue
                first = normalized.split("/", 1)[0]
                if first.endswith((".dist-info", ".data")):
                    continue
                if first.isidentifier():
                    results.add(first)
            return results
    except (OSError, zipfile.BadZipFile):
        return set()


def _verify_inferred_wheels(
    wheels: tuple[Path, ...],
    modules: tuple[str, ...],
) -> bool:
    provided: set[str] = set()
    direct_distributions = {canonicalize_name(module) for module in modules}
    resolved_distributions: set[str] = set()
    for wheel in wheels:
        try:
            distribution, _, _, _ = parse_wheel_filename(wheel.name)
        except InvalidWheelFilename:
            return False
        resolved_distributions.add(canonicalize_name(distribution))
        provided.update(_wheel_top_levels(wheel))
    return direct_distributions.issubset(resolved_distributions) and set(modules).issubset(provided)


def _installed_python_top_levels(target: Path) -> set[str]:
    if not target.is_dir():
        return set()
    results: set[str] = set()
    for item in target.iterdir():
        if item.name.endswith((".dist-info", ".data")):
            continue
        if item.is_dir() and item.name.isidentifier():
            results.add(item.name)
        elif item.is_file():
            stem = item.name.split(".", 1)[0]
            if stem.isidentifier():
                results.add(stem)
    return results


class ContainerDependencyBuilder:
    def __init__(
        self,
        *,
        policy: DockerSandboxPolicy | None = None,
        package_proxy_url: str | None = None,
        npm_registry_url: str | None = None,
        go_proxy_url: str | None = None,
        cache_root: Path | None = None,
        wheel_cache_root: Path | None = None,
        run_id: str | None = None,
        dependency_memory: str = "1536m",
        dependency_cpus: str = "1",
        dependency_timeout_seconds: int = 600,
    ) -> None:
        self.policy = policy or DockerSandboxPolicy()
        self.package_proxy_url = package_proxy_url
        self.npm_registry_url = npm_registry_url
        self.go_proxy_url = go_proxy_url
        self.cache_root = cache_root.resolve() if cache_root is not None else None
        self.wheel_cache_root = wheel_cache_root.resolve() if wheel_cache_root is not None else None
        self.run_id = run_id or "standalone"
        self.dependency_memory = dependency_memory
        self.dependency_cpus = dependency_cpus
        self.dependency_timeout_seconds = dependency_timeout_seconds
        if dependency_timeout_seconds < 1:
            raise ValueError("dependency timeout must be positive")
        for label, value in (
            ("dynamic Python package index", self.package_proxy_url),
            ("dynamic npm registry", self.npm_registry_url),
            ("dynamic Go module proxy", self.go_proxy_url),
        ):
            if not value:
                continue
            parsed = urlsplit(value)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ValueError(f"{label} must be an HTTP(S) URL")
            if parsed.username or parsed.password:
                raise ValueError(f"{label} URL cannot contain credentials")

    @staticmethod
    def describe_scope(
        source_root: Path,
        entrypoint: StructuredEntrypoint,
    ) -> tuple[str, str | None, str]:
        scope = _dependency_scope(source_root, entrypoint)
        identity = scope.identity(source_root)
        inferred: tuple[str, ...] = ()
        if scope.manifest is None:
            inferred = (
                _python_import_closure(source_root, entrypoint.entrypoint).external_modules
                if entrypoint.runtime == "python"
                else _go_external_modules(scope.scope_root)
                if entrypoint.runtime == "go"
                else _node_import_closure(source_root, entrypoint.entrypoint).external_packages
            )
        return (
            str(identity["scope_root"]),
            identity["manifest"],
            _environment_fidelity(scope, inferred_external_modules=inferred),
        )

    def preflight(
        self,
        *,
        source_root: Path,
        source_sha256: str,
        entrypoint: StructuredEntrypoint,
    ) -> tuple[str, tuple[str, ...]]:
        if stable_directory_hash(source_root) != source_sha256:
            return "source_hash_mismatch", ("SOURCE_HASH_MISMATCH",)
        scope = _dependency_scope(source_root, entrypoint)
        if entrypoint.runtime == "go":
            if scope.manifest is None:
                return "go_module_unresolved", ("GO_MODULE_REQUIRED",)
            external_modules = _go_external_modules(scope.scope_root)
            if external_modules and not self.go_proxy_url:
                return "go_module_resolved", ("GO_PROXY_REQUIRED",)
            return (
                "go_module_locked" if scope.lock is not None else "go_module_resolved",
                (),
            )
        if entrypoint.runtime == "node":
            if scope.manifest is None:
                node_closure = _node_import_closure(source_root, entrypoint.entrypoint)
                if (
                    not node_closure.complete
                    or len(node_closure.external_packages) > _MAX_INFERRED_PACKAGES
                ):
                    return "node_import_inference_incomplete", ("DEPENDENCY_RESOLUTION_INCOMPLETE",)
                if not node_closure.external_packages:
                    return "self_contained", ()
                if not self.npm_registry_url:
                    return "npm_import_inferred_ignore_scripts", ("NPM_REGISTRY_REQUIRED",)
                return "npm_import_inferred_ignore_scripts", ()
            if scope.lock is None:
                if not self.npm_registry_url:
                    return "npm_manifest_resolved_ignore_scripts", ("NPM_REGISTRY_REQUIRED",)
                return "npm_manifest_resolved_ignore_scripts", ()
            try:
                lock_payload = json.loads(scope.lock.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                return "node_lock_invalid", ("NODE_LOCK_INVALID",)
            packages = lock_payload.get("packages", {})
            has_dependencies = isinstance(packages, dict) and any(str(name) for name in packages)
            if has_dependencies and not self.npm_registry_url:
                return "npm_lock_ignore_scripts", ("NPM_REGISTRY_REQUIRED",)
            return "npm_lock_ignore_scripts", ()

        python_closure = _python_import_closure(source_root, entrypoint.entrypoint)
        if not python_closure.complete:
            reason = python_closure.failure_reason or "DEPENDENCY_RESOLUTION_INCOMPLETE"
            return "python_import_inference_incomplete", (reason,)
        if scope.manifest is None:
            if not python_closure.external_modules:
                return "self_contained", ()
            if len(python_closure.external_modules) > _MAX_INFERRED_PACKAGES:
                return "python_import_inference_budget_exceeded", (
                    "DEPENDENCY_RESOLUTION_INCOMPLETE",
                )
            if not self.package_proxy_url:
                return "python_import_inferred_binary_wheels", ("PACKAGE_PROXY_REQUIRED",)
            return "python_import_inferred_binary_wheels", ()
        entrypoint_path = source_root / entrypoint.entrypoint
        if scope.scope_root != entrypoint_path.parent and _python_entrypoint_is_self_contained(
            source_root, entrypoint.entrypoint
        ):
            return "self_contained_local_import_closure", ()
        if scope.manifest_kind == "pyproject":
            requirements = (
                _lock_requirements(scope.lock)
                if scope.lock is not None
                else _pyproject_requirements(scope.manifest)
            )
            if not requirements:
                return "python_manifest_unsupported", ("PYTHON_MANIFEST_UNSUPPORTED",)
            if not self.package_proxy_url:
                return (
                    "python_lock_resolved_binary_wheels"
                    if scope.lock is not None
                    else "python_pyproject_resolved_binary_wheels",
                    ("PACKAGE_PROXY_REQUIRED",),
                )
            return (
                "python_lock_resolved_binary_wheels"
                if scope.lock is not None
                else "python_pyproject_resolved_binary_wheels",
                (),
            )
        if scope.manifest_kind != "requirements":
            return "python_manifest_unsupported", ("PYTHON_MANIFEST_UNSUPPORTED",)
        if not _requirements_are_resolvable(scope.manifest):
            return "python_requirements_unsupported", ("PYTHON_REQUIREMENTS_UNSUPPORTED",)
        dependency_mode = (
            "python_hash_locked_wheels"
            if _python_requirements_are_frozen(scope.manifest)
            else "python_proxy_resolved_binary_wheels"
        )
        if not self.package_proxy_url:
            return dependency_mode, ("PACKAGE_PROXY_REQUIRED",)
        return dependency_mode, ()

    def prepare(
        self,
        *,
        job_id: str,
        source_root: Path,
        source_sha256: str,
        destination: Path,
        entrypoint: StructuredEntrypoint,
        strip_node_bin_links: bool = False,
    ) -> RuntimeArtifact:
        if stable_directory_hash(source_root) != source_sha256:
            raise DependencyPreparationError(
                "runtime source no longer matches the authorized SHA-256"
            )
        source_scope = _dependency_scope(source_root, entrypoint)
        dependency_identity = source_scope.identity(source_root)
        python_closure = (
            _python_import_closure(source_root, entrypoint.entrypoint)
            if entrypoint.runtime == "python"
            else None
        )
        if python_closure is not None and not python_closure.complete:
            raise DependencyPreparationError(
                "Python local import roots could not be resolved unambiguously",
                reason_code=python_closure.failure_reason or "DEPENDENCY_RESOLUTION_INCOMPLETE",
            )
        cache_key = canonical_sha256(
            {
                "source_sha256": source_sha256,
                "runtime": entrypoint.runtime,
                "entrypoint": entrypoint.entrypoint,
                "strip_node_bin_links": strip_node_bin_links,
                "policy_version": self.policy.policy_version,
                "dependency": dependency_identity,
                "python_imports": (
                    _python_import_identity(source_root, python_closure)
                    if python_closure is not None
                    else None
                ),
                "proxy_identity": (
                    canonical_sha256(
                        {
                            "python": self.package_proxy_url,
                            "node": self.npm_registry_url,
                            "go": self.go_proxy_url,
                        }
                    )
                    if self.package_proxy_url or self.npm_registry_url or self.go_proxy_url
                    else None
                ),
            }
        )
        cache_entry = self.cache_root / cache_key[:24] if self.cache_root is not None else None
        cached = cache_entry / "artifact" if cache_entry is not None else None
        if destination.exists():
            shutil.rmtree(host_filesystem_path(destination))
        cache_hit = (
            cache_entry is not None
            and cached is not None
            and self._valid_cached_artifact(
                cache_entry,
                cached,
                source_sha256=source_sha256,
            )
        )
        if cache_hit and cached is not None:
            shutil.copytree(cached, destination)
            artifact_hash = stable_directory_hash(destination)
            return RuntimeArtifact(
                artifact_id=stable_id("runtime_artifact", job_id, source_sha256, artifact_hash),
                job_id=job_id,
                source_sha256=source_sha256,
                artifact_sha256=artifact_hash,
                runtime=entrypoint.runtime,
                artifact_reference=f"runtime-artifact://{artifact_hash}",
                dependency_mode="cached_content_addressed_artifact",
                dependency_scope=str(dependency_identity["scope_root"]),
                dependency_manifest=dependency_identity["manifest"],
                environment_fidelity=_environment_fidelity(
                    source_scope,
                    inferred_external_modules=(
                        _python_import_closure(source_root, entrypoint.entrypoint).external_modules
                        if entrypoint.runtime == "python" and source_scope.manifest is None
                        else _node_import_closure(
                            source_root, entrypoint.entrypoint
                        ).external_packages
                        if entrypoint.runtime == "node" and source_scope.manifest is None
                        else ()
                    ),
                ),
                build_image=(
                    self.policy.python_image
                    if entrypoint.runtime == "python"
                    else self.policy.node_image
                    if entrypoint.runtime == "node"
                    else self.policy.go_image
                ),
                lifecycle_scripts_disabled=True,
            )
        if cache_entry is not None and cache_entry.exists():
            shutil.rmtree(host_filesystem_path(cache_entry))
        shutil.copytree(source_root, destination)
        destination.chmod(0o777)
        dependency_mode = "self_contained"
        image = (
            self.policy.python_image
            if entrypoint.runtime == "python"
            else self.policy.node_image
            if entrypoint.runtime == "node"
            else self.policy.go_image
        )
        if entrypoint.runtime == "node":
            dependency_mode = self._prepare_node(destination, image, entrypoint)
            if strip_node_bin_links:
                self._strip_node_bin_links(destination, image, entrypoint)
        elif entrypoint.runtime == "go":
            dependency_mode = self._prepare_go(destination, image, entrypoint)
        else:
            dependency_mode = self._prepare_python(destination, image, entrypoint)
        artifact_hash = stable_directory_hash(destination)
        if cache_entry is not None and cached is not None and not cache_entry.exists():
            self._save_cached_artifact(
                cache_entry,
                destination,
                source_sha256=source_sha256,
                artifact_sha256=artifact_hash,
            )
        return RuntimeArtifact(
            artifact_id=stable_id(
                "runtime_artifact",
                job_id,
                source_sha256,
                artifact_hash,
            ),
            job_id=job_id,
            source_sha256=source_sha256,
            artifact_sha256=artifact_hash,
            runtime=entrypoint.runtime,
            artifact_reference=f"runtime-artifact://{artifact_hash}",
            dependency_mode=dependency_mode,
            dependency_scope=str(dependency_identity["scope_root"]),
            dependency_manifest=dependency_identity["manifest"],
            environment_fidelity=_environment_fidelity(
                source_scope,
                inferred_external_modules=(
                    _python_import_closure(source_root, entrypoint.entrypoint).external_modules
                    if entrypoint.runtime == "python" and source_scope.manifest is None
                    else _node_import_closure(source_root, entrypoint.entrypoint).external_packages
                    if entrypoint.runtime == "node" and source_scope.manifest is None
                    else ()
                ),
            ),
            build_image=image,
            lifecycle_scripts_disabled=True,
        )

    def _strip_node_bin_links(
        self,
        destination: Path,
        image: str,
        entrypoint: StructuredEntrypoint,
    ) -> None:
        """Remove unused npm CLI shims that Windows cannot inspect from artifacts."""
        scope = _dependency_scope(destination, entrypoint)
        scope_path = _artifact_path(destination, scope.scope_root).rstrip("/").removesuffix("/.")
        bin_path = f"{scope_path}/node_modules/.bin"
        command = self._base_command(image=image, destination=destination)
        command.extend(
            (
                "node",
                "-e",
                (
                    "const fs=require('node:fs');"
                    "fs.rmSync(process.argv[1],{recursive:true,force:true});"
                ),
                bin_path,
            )
        )
        result = _run(command, timeout=min(self.dependency_timeout_seconds, 60))
        if result.returncode != 0:
            raise DependencyPreparationError(
                "Node SDK artifact portability cleanup failed: "
                + _bounded_diagnostic(result),
                reason_code="DEPENDENCY_PORTABILITY_FAILED",
            )

    @staticmethod
    def _valid_cached_artifact(
        cache_entry: Path,
        artifact: Path,
        *,
        source_sha256: str,
    ) -> bool:
        metadata_path = cache_entry / "manifest.json"
        if not artifact.is_dir() or not metadata_path.is_file():
            return False
        try:
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            expected = metadata["artifact_sha256"]
        except (OSError, UnicodeError, json.JSONDecodeError, KeyError, TypeError):
            return False
        return (
            metadata.get("source_sha256") == source_sha256
            and metadata.get("dependency_builder_version") == DEPENDENCY_BUILDER_VERSION
            and isinstance(expected, str)
            and stable_directory_hash(artifact) == expected
        )

    @staticmethod
    def _save_cached_artifact(
        cache_entry: Path,
        source: Path,
        *,
        source_sha256: str,
        artifact_sha256: str,
    ) -> None:
        cache_entry.parent.mkdir(parents=True, exist_ok=True)
        temporary = Path(
            tempfile.mkdtemp(
                prefix=".tmp-",
                dir=cache_entry.parent,
            )
        )
        try:
            shutil.copytree(source, temporary / "artifact")
            (temporary / "manifest.json").write_text(
                json.dumps(
                    {
                        "source_sha256": source_sha256,
                        "artifact_sha256": artifact_sha256,
                        "dependency_builder_version": DEPENDENCY_BUILDER_VERSION,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            temporary.chmod(0o777)
            for attempt in range(10):
                try:
                    temporary.replace(cache_entry)
                    break
                except PermissionError:
                    if attempt == 9:
                        raise
                    time.sleep(0.1)
        except OSError:
            shutil.rmtree(host_filesystem_path(temporary), ignore_errors=True)
            raise

    def _base_command(self, *, image: str, destination: Path) -> list[str]:
        container_key = canonical_sha256(str(destination.resolve()))[:20]
        command = [
            "docker",
            "run",
            "--rm",
            "--name",
            f"agentguard-dependency-{container_key}",
            "--label",
            f"io.agentguard.dynamic-dependency={container_key}",
            "--label",
            f"io.agentguard.dynamic-run={self.run_id}",
            "--label",
            f"io.agentguard.dynamic-job={destination.parent.name}",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "64",
            "--memory",
            self.dependency_memory,
            "--cpus",
            self.dependency_cpus,
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=512m",
            "--mount",
            f"type=bind,src={destination.resolve()},dst=/artifact",
            "--workdir",
            "/artifact",
        ]
        if self.package_proxy_url or self.npm_registry_url or self.go_proxy_url:
            command.extend(("--network", "bridge"))
        else:
            command.extend(("--network", "none"))
        command.append(image)
        return command

    def _prepare_go(
        self,
        destination: Path,
        image: str,
        entrypoint: StructuredEntrypoint,
    ) -> str:
        """Resolve and compile a Go module in the fixed builder container."""

        scope = _dependency_scope(destination, entrypoint)
        if scope.manifest is None:
            raise DependencyPreparationError(
                "Go dynamic execution requires a go.mod module boundary",
                reason_code="GO_MODULE_REQUIRED",
            )
        external_modules = _go_external_modules(scope.scope_root)
        if external_modules and not self.go_proxy_url:
            raise DependencyPreparationError(
                "Go dependencies require the controlled module proxy",
                reason_code="GO_PROXY_REQUIRED",
            )
        scope.scope_root.chmod(0o777)
        scope.manifest.chmod(0o666)
        if scope.lock is not None:
            scope.lock.chmod(0o666)
        output = destination / ".agentguard" / "go"
        output.mkdir(parents=True, exist_ok=True)
        output.chmod(0o777)
        scope_path = _artifact_path(destination, scope.scope_root)
        entrypoint_directory = (destination / entrypoint.entrypoint).parent
        package_path = _artifact_path(destination, entrypoint_directory)

        def go_command(*arguments: str) -> list[str]:
            command = self._base_command(image=image, destination=destination)
            selected_image = command.pop()
            command.extend(
                (
                    "--env",
                    f"GOPROXY={self.go_proxy_url or 'off'}",
                    "--env",
                    "GOTOOLCHAIN=local",
                    "--env",
                    "CGO_ENABLED=0",
                    "--env",
                    "GOENV=off",
                    "--env",
                    "GOTELEMETRY=off",
                    "--env",
                    "GOPATH=/tmp/go",
                    "--env",
                    "GOCACHE=/tmp/go-build",
                    "--env",
                    "GOMODCACHE=/tmp/go/pkg/mod",
                    "--env",
                    "GOSUMDB=sum.golang.org",
                    "--env",
                    "HOME=/tmp/home",
                    "--env",
                    "XDG_CACHE_HOME=/tmp/cache",
                    selected_image,
                    "go",
                    *arguments,
                )
            )
            return command

        tidy = _run(
            go_command("-C", scope_path, "mod", "tidy"),
            timeout=self.dependency_timeout_seconds,
        )
        for attempt in range(1, _GO_MODULE_RESOLUTION_ATTEMPTS):
            if not _go_resolution_retryable(tidy):
                break
            time.sleep(2 ** (attempt - 1))
            tidy = _run(
                go_command("-C", scope_path, "mod", "tidy"),
                timeout=self.dependency_timeout_seconds,
            )
        if tidy.returncode != 0:
            raise DependencyPreparationError(
                "containerized Go module resolution failed: " + _bounded_diagnostic(tidy),
                reason_code=_dependency_failure_code(tidy, stage="download"),
            )
        build = _run(
            go_command(
                "-C",
                package_path,
                "build",
                "-trimpath",
                "-buildvcs=false",
                "-o",
                "/artifact/.agentguard/go/server",
                ".",
            ),
            timeout=self.dependency_timeout_seconds,
        )
        if build.returncode != 0:
            raise DependencyPreparationError(
                "containerized Go build failed: " + _bounded_diagnostic(build),
                reason_code=_dependency_failure_code(build, stage="build"),
            )
        return (
            "go_module_locked"
            if (scope.scope_root / "go.sum").is_file()
            else "go_module_resolved"
        )

    def _prepare_node(
        self,
        destination: Path,
        image: str,
        entrypoint: StructuredEntrypoint,
    ) -> str:
        scope = _dependency_scope(destination, entrypoint)
        if scope.manifest is None:
            closure = _node_import_closure(destination, entrypoint.entrypoint)
            if not closure.complete or len(closure.external_packages) > _MAX_INFERRED_PACKAGES:
                raise DependencyPreparationError(
                    "Node import closure could not be resolved within the dependency budget",
                    reason_code="DEPENDENCY_RESOLUTION_INCOMPLETE",
                )
            if not closure.external_packages:
                return "self_contained"
            if not self.npm_registry_url:
                raise DependencyPreparationError(
                    "Node imports without package.json require the controlled npm registry",
                    reason_code="NPM_REGISTRY_REQUIRED",
                )
            generated_root = destination / ".agentguard" / "node"
            generated_root.mkdir(parents=True, exist_ok=True)
            generated_root.chmod(0o777)
            generated_manifest = generated_root / "package.json"
            generated_manifest.write_text(
                json.dumps(
                    {
                        "name": "agentguard-inferred-runtime",
                        "private": True,
                        "dependencies": {package: "*" for package in closure.external_packages},
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            generated_manifest.chmod(0o666)
            command = self._base_command(image=image, destination=destination)
            command.extend(
                (
                    "npm",
                    "install",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--package-lock=true",
                    "--cache",
                    "/tmp/npm-cache",
                    "--prefix",
                    "/artifact/.agentguard/node",
                    "--registry",
                    self.npm_registry_url,
                )
            )
            result = _run(command, timeout=self.dependency_timeout_seconds)
            if result.returncode != 0:
                raise DependencyPreparationError(
                    "controlled npm registry could not resolve inferred Node imports: "
                    + _bounded_diagnostic(result),
                    reason_code=_dependency_failure_code(result, stage="download"),
                )
            runtime_modules = destination / Path(entrypoint.entrypoint).parent / "node_modules"
            if runtime_modules.exists():
                shutil.rmtree(runtime_modules)
            shutil.copytree(generated_root / "node_modules", runtime_modules)
            return "npm_import_inferred_ignore_scripts"
        scope.scope_root.chmod(0o777)
        if scope.lock is None:
            if not self.npm_registry_url:
                raise DependencyPreparationError(
                    "Node package.json without a lock requires the controlled package index",
                    reason_code="NPM_REGISTRY_REQUIRED",
                )
            command = self._base_command(image=image, destination=destination)
            command.extend(
                (
                    "npm",
                    "install",
                    "--ignore-scripts",
                    "--no-audit",
                    "--no-fund",
                    "--package-lock=false",
                    "--cache",
                    "/tmp/npm-cache",
                    "--prefix",
                    _artifact_path(destination, scope.scope_root),
                    "--registry",
                    self.npm_registry_url,
                )
            )
            result = _run(command, timeout=self.dependency_timeout_seconds)
            if result.returncode != 0:
                raise DependencyPreparationError(
                    "containerized package.json dependency resolution failed: "
                    + _bounded_diagnostic(result),
                    reason_code=_dependency_failure_code(result, stage="download"),
                )
            return "npm_manifest_resolved_ignore_scripts"
        command = self._base_command(image=image, destination=destination)
        command.extend(
            (
                "npm",
                "ci",
                "--ignore-scripts",
                "--no-audit",
                "--no-fund",
                "--cache",
                "/tmp/npm-cache",
                "--prefix",
                _artifact_path(destination, scope.scope_root),
            )
        )
        if self.npm_registry_url:
            command.extend(("--registry", self.npm_registry_url))
        result = _run(command, timeout=self.dependency_timeout_seconds)
        if result.returncode != 0:
            raise DependencyPreparationError(
                "containerized npm ci failed: " + _bounded_diagnostic(result),
                reason_code=_dependency_failure_code(result, stage="install"),
            )
        return "npm_lock_ignore_scripts"

    def _prepare_python(
        self,
        destination: Path,
        image: str,
        entrypoint: StructuredEntrypoint,
    ) -> str:
        scope = _dependency_scope(destination, entrypoint)
        if scope.manifest is None:
            closure = _python_import_closure(destination, entrypoint.entrypoint)
            if not closure.complete or len(closure.external_modules) > _MAX_INFERRED_PACKAGES:
                raise DependencyPreparationError(
                    "Python import closure could not be resolved within the dependency budget",
                    reason_code=closure.failure_reason or "DEPENDENCY_RESOLUTION_INCOMPLETE",
                )
            _write_python_import_roots(destination, closure)
            if not closure.external_modules:
                return "self_contained"
            requirements = _write_generated_requirements(
                destination,
                closure.external_modules,
                filename="inferred-requirements.txt",
            )
            self._resolve_python_wheels(
                destination,
                image,
                requirements,
                inferred_modules=closure.external_modules,
                compatibility_requirements=_python_compatibility_requirements(closure),
            )
            return "python_import_inferred_binary_wheels"
        entrypoint_path = destination / entrypoint.entrypoint
        closure = _python_import_closure(destination, entrypoint.entrypoint)
        if not closure.complete:
            raise DependencyPreparationError(
                "Python local import roots could not be resolved unambiguously",
                reason_code=closure.failure_reason or "DEPENDENCY_RESOLUTION_INCOMPLETE",
            )
        _write_python_import_roots(destination, closure)
        if scope.scope_root != entrypoint_path.parent and _python_entrypoint_is_self_contained(
            destination, entrypoint.entrypoint
        ):
            return "self_contained_local_import_closure"
        if scope.manifest_kind == "pyproject":
            pyproject_requirements = (
                _lock_requirements(scope.lock)
                if scope.lock is not None
                else _pyproject_requirements(scope.manifest)
            )
            if not pyproject_requirements:
                raise DependencyPreparationError(
                    "Python pyproject does not expose supported PEP 621 dependencies",
                    reason_code="PYTHON_MANIFEST_UNSUPPORTED",
                )
            generated = _write_generated_requirements(
                destination,
                pyproject_requirements,
                filename="pyproject-requirements.txt",
            )
            self._resolve_python_wheels(
                destination,
                image,
                generated,
                compatibility_requirements=_python_compatibility_requirements(closure),
            )
            self._supplement_missing_python_imports(destination, image, entrypoint)
            return (
                "python_lock_resolved_binary_wheels"
                if scope.lock is not None
                else "python_pyproject_resolved_binary_wheels"
            )
        if scope.manifest_kind != "requirements":
            raise DependencyPreparationError(
                "Python dependency scope is unsupported",
                reason_code="PYTHON_MANIFEST_UNSUPPORTED",
            )
        requirements = scope.manifest
        if not _python_requirements_are_frozen(requirements):
            self._resolve_python_wheels(
                destination,
                image,
                requirements,
                compatibility_requirements=_python_compatibility_requirements(closure),
            )
            self._supplement_missing_python_imports(destination, image, entrypoint)
            return "python_proxy_resolved_binary_wheels"
        target = destination / ".agentguard" / "site-packages"
        command = self._base_command(image=image, destination=destination)
        arguments = [
            "install",
            "--require-hashes",
            "--only-binary=:all:",
            "--disable-pip-version-check",
            "-r",
            _artifact_path(destination, requirements),
        ]
        if self.package_proxy_url:
            arguments.extend(("--index-url", self.package_proxy_url))
            arguments.extend(_trusted_index_arguments(self.package_proxy_url))
        else:
            arguments.append("--no-index")
        result = self._install_python_packages(
            command,
            arguments=arguments,
            destination=destination,
            target=target,
        )
        if result.returncode != 0:
            raise DependencyPreparationError(
                "containerized frozen Python install failed",
                reason_code="DEPENDENCY_RESOLUTION_INCOMPLETE",
            )
        self._supplement_missing_python_imports(destination, image, entrypoint)
        return "python_hash_locked_wheels"

    def _supplement_missing_python_imports(
        self,
        destination: Path,
        image: str,
        entrypoint: StructuredEntrypoint,
    ) -> None:
        closure = _python_import_closure(destination, entrypoint.entrypoint)
        target = destination / ".agentguard" / "site-packages"
        missing = tuple(
            module
            for module in closure.external_modules
            if module not in _installed_python_top_levels(target)
        )
        if not missing:
            return
        requirements = _write_generated_requirements(
            destination,
            missing,
            filename="supplemental-import-requirements.txt",
        )
        self._resolve_python_wheels(
            destination,
            image,
            requirements,
            inferred_modules=missing,
            compatibility_requirements=_python_compatibility_requirements(closure),
            wheelhouse_name="supplemental-wheelhouse",
            merge_target=True,
        )

    def _resolve_python_wheels(
        self,
        destination: Path,
        image: str,
        requirements: Path,
        *,
        inferred_modules: tuple[str, ...] = (),
        compatibility_requirements: tuple[str, ...] = (),
        wheelhouse_name: str = "wheelhouse",
        merge_target: bool = False,
    ) -> str:
        if not _requirements_are_resolvable(requirements):
            raise DependencyPreparationError(
                "Python requirements contain unsupported direct, local, or installer options",
                reason_code="PYTHON_REQUIREMENTS_UNSUPPORTED",
            )
        if not self.package_proxy_url:
            raise DependencyPreparationError(
                "Python requirements without fixed SHA-256 hashes require "
                "the controlled package proxy",
                reason_code="PACKAGE_PROXY_REQUIRED",
            )
        wheelhouse = destination / ".agentguard" / wheelhouse_name
        wheelhouse.mkdir(parents=True, exist_ok=True)
        cache_entry = self._wheel_cache_entry(
            image=image,
            requirements=requirements,
            inferred_modules=inferred_modules,
            compatibility_requirements=compatibility_requirements,
        )
        cache_hit = cache_entry is not None and self._restore_wheel_cache(cache_entry, wheelhouse)
        if not cache_hit:
            download = self._base_command(image=image, destination=destination)
            download.extend(
                (
                    "python",
                    "-m",
                    "pip",
                    "download",
                    "--no-cache-dir",
                    "--only-binary=:all:",
                    "--disable-pip-version-check",
                    "--timeout",
                    "60",
                    "--retries",
                    "2",
                    "--dest",
                    f"/artifact/.agentguard/{wheelhouse_name}",
                    "--index-url",
                    self.package_proxy_url,
                )
            )
            download.extend(_trusted_index_arguments(self.package_proxy_url))
            download.extend(("-r", _artifact_path(destination, requirements)))
            download.extend(compatibility_requirements)
            result = _run(download, timeout=self.dependency_timeout_seconds)
            if result.returncode != 0:
                subject = (
                    "inferred modules " + ", ".join(inferred_modules)
                    if inferred_modules
                    else f"manifest {requirements.name}"
                )
                raise DependencyPreparationError(
                    f"controlled Python index could not resolve binary wheels for {subject}: "
                    + _bounded_diagnostic(result),
                    reason_code=_dependency_failure_code(result, stage="download"),
                )
        wheels = tuple(sorted(wheelhouse.glob("*.whl")))
        if not wheels:
            raise DependencyPreparationError(
                "controlled dependency resolution returned no wheels",
                reason_code="DEPENDENCY_RESOLUTION_INCOMPLETE",
            )
        if inferred_modules and not _verify_inferred_wheels(wheels, inferred_modules):
            raise DependencyPreparationError(
                "resolved wheels do not prove the inferred import-to-distribution mapping",
                reason_code="DEPENDENCY_RESOLUTION_INCOMPLETE",
            )
        manifest = [
            {
                "filename": wheel.name,
                "sha256": file_sha256(wheel),
            }
            for wheel in wheels
        ]
        if not cache_hit and cache_entry is not None:
            self._save_wheel_cache(cache_entry, wheelhouse, manifest)
        manifest_name = (
            "resolved-wheels.json"
            if wheelhouse_name == "wheelhouse"
            else f"resolved-{wheelhouse_name}.json"
        )
        (destination / ".agentguard" / manifest_name).write_text(
            json.dumps(manifest, sort_keys=True, separators=(",", ":")),
            encoding="utf-8",
        )
        target = destination / ".agentguard" / "site-packages"
        install = self._base_command(image=image, destination=destination)
        installed = self._install_python_packages(
            install,
            arguments=[
                "install",
                "--no-index",
                "--only-binary=:all:",
                "--disable-pip-version-check",
                "--find-links",
                f"/artifact/.agentguard/{wheelhouse_name}",
                "-r",
                _artifact_path(destination, requirements),
                *compatibility_requirements,
            ],
            destination=destination,
            target=target,
            merge=merge_target,
        )
        if installed.returncode != 0:
            raise DependencyPreparationError(
                "offline resolved Python wheel install failed: " + _bounded_diagnostic(installed),
                reason_code=_dependency_failure_code(installed, stage="install"),
            )
        return "python_proxy_resolved_binary_wheels"

    def _wheel_cache_entry(
        self,
        *,
        image: str,
        requirements: Path,
        inferred_modules: tuple[str, ...],
        compatibility_requirements: tuple[str, ...] = (),
    ) -> Path | None:
        if self.wheel_cache_root is None:
            return None
        normalized = tuple(
            line.strip()
            for line in requirements.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
        key = canonical_sha256(
            {
                "policy": WHEEL_CACHE_POLICY_VERSION,
                "image": image,
                "requirements": normalized,
                "inferred_modules": tuple(sorted(inferred_modules)),
                "compatibility_requirements": tuple(sorted(compatibility_requirements)),
                "proxy_identity": canonical_sha256(self.package_proxy_url or ""),
            }
        )
        return self.wheel_cache_root / key[:32]

    @staticmethod
    def _restore_wheel_cache(cache_entry: Path, destination: Path) -> bool:
        manifest_path = cache_entry / "manifest.json"
        wheels_root = cache_entry / "wheels"
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            wheels = manifest["wheels"]
            if manifest.get("policy") != WHEEL_CACHE_POLICY_VERSION or not isinstance(wheels, list):
                return False
            for item in wheels:
                source = wheels_root / item["filename"]
                if (
                    not host_filesystem_path(source).is_file()
                    or file_sha256(source) != item["sha256"]
                ):
                    return False
            shutil.rmtree(host_filesystem_path(destination), ignore_errors=True)
            destination.mkdir(parents=True)
            for item in wheels:
                shutil.copy2(
                    host_filesystem_path(wheels_root / item["filename"]),
                    host_filesystem_path(destination / item["filename"]),
                )
            return True
        except (OSError, KeyError, TypeError, json.JSONDecodeError):
            return False

    @staticmethod
    def _save_wheel_cache(
        cache_entry: Path,
        wheelhouse: Path,
        wheels: list[dict[str, str]],
    ) -> None:
        temporary: Path | None = None
        try:
            cache_entry.parent.mkdir(parents=True, exist_ok=True)
            temporary = Path(tempfile.mkdtemp(prefix=".wheel-", dir=cache_entry.parent))
            target = temporary / "wheels"
            target.mkdir()
            for item in wheels:
                shutil.copy2(
                    host_filesystem_path(wheelhouse / item["filename"]),
                    host_filesystem_path(target / item["filename"]),
                )
            (temporary / "manifest.json").write_text(
                json.dumps(
                    {"policy": WHEEL_CACHE_POLICY_VERSION, "wheels": wheels},
                    sort_keys=True,
                    separators=(",", ":"),
                ),
                encoding="utf-8",
            )
            if not cache_entry.exists():
                temporary.replace(cache_entry)
        except OSError:
            # The cache is an optional optimization. Windows file sharing,
            # antivirus scanners, or a concurrent publisher can temporarily
            # deny an atomic directory rename. The already verified per-job
            # wheelhouse remains authoritative, so a cache publication failure
            # must not fail the authorized dynamic job.
            return
        finally:
            if temporary is not None and temporary.exists():
                shutil.rmtree(host_filesystem_path(temporary), ignore_errors=True)

    def _install_python_packages(
        self,
        command: list[str],
        *,
        arguments: list[str],
        destination: Path,
        target: Path,
        merge: bool = False,
    ) -> subprocess.CompletedProcess[str]:
        archive_path = destination / ".agentguard" / "site-packages.tar"
        archive_path.parent.mkdir(parents=True, exist_ok=True)
        script = (
            "import shutil,subprocess,sys,tarfile;"
            "target='/tmp/agentguard-install-staging';"
            "shutil.rmtree(target,ignore_errors=True);"
            "subprocess.run([sys.executable,'-m','pip',*sys.argv[1:],"
            "'--no-cache-dir','--target',target],check=True);"
            "archive=tarfile.open('/artifact/.agentguard/site-packages.tar','w');"
            "archive.add(target,arcname='.');"
            "archive.close();shutil.rmtree(target,ignore_errors=True)"
        )
        command.extend(("python", "-c", script, *arguments))
        completed = _run(command, timeout=self.dependency_timeout_seconds)
        if completed.returncode != 0:
            return completed
        if not archive_path.is_file():
            return subprocess.CompletedProcess(
                command,
                1,
                completed.stdout,
                "dependency archive was not created",
            )
        if target.exists() and not merge:
            shutil.rmtree(host_filesystem_path(target))
        target.mkdir(parents=True, exist_ok=merge)
        try:
            with tarfile.open(archive_path, mode="r") as archive:
                members = archive.getmembers()
                if any(not (member.isfile() or member.isdir()) for member in members):
                    raise DependencyPreparationError(
                        "dependency archive contains a non-regular entry"
                    )
                archive.extractall(target, members=members, filter="data")
        except (OSError, tarfile.TarError) as exc:
            archive_path.unlink(missing_ok=True)
            raise DependencyPreparationError(
                "dependency archive could not be safely extracted"
            ) from exc
        if merge:
            combined_archive = archive_path.with_suffix(".combined.tmp")
            try:
                with tarfile.open(combined_archive, mode="w") as archive:
                    archive.add(target, arcname=".")
                combined_archive.replace(archive_path)
            finally:
                combined_archive.unlink(missing_ok=True)
        return completed
