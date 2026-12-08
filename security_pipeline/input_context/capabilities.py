"""Conservative capability extraction used only as downstream comparison context."""

from __future__ import annotations

import ast
from collections import defaultdict
from pathlib import Path


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


class _CapabilityVisitor(ast.NodeVisitor):
    def __init__(self, relative_path: str) -> None:
        self.relative_path = relative_path
        self.current_handler = "<module>"
        self.capabilities: dict[str, set[str]] = defaultdict(set)
        self.evidence: dict[str, set[str]] = defaultdict(set)
        self.capability_evidence: dict[str, dict[str, set[str]]] = defaultdict(
            lambda: defaultdict(set)
        )

    def _record(self, capability: str, line: int) -> None:
        self.capabilities[self.current_handler].add(capability)
        location = f"{self.relative_path}:{line}"
        self.evidence[self.current_handler].add(location)
        self.capability_evidence[self.current_handler][capability].add(location)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        previous = self.current_handler
        self.current_handler = node.name
        self.generic_visit(node)
        self.current_handler = previous

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = _qualified_name(node.func).casefold()
        if name in {
            "os.remove",
            "os.unlink",
            "pathlib.path.unlink",
            "shutil.rmtree",
        } or name.endswith((".rmdir", ".unlink")):
            self._record("filesystem_write", node.lineno)
        elif name.endswith((".delete", ".discard", ".pop", ".remove")):
            self._record("state_write", node.lineno)
        if name == "open" or name.endswith(
            (".open", ".read_text", ".read_bytes", ".write_text", ".write_bytes")
        ):
            mode = ""
            if len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
                mode = str(node.args[1].value)
            if any(flag in mode for flag in ("w", "a", "x", "+")) or name.endswith(
                (".write_text", ".write_bytes")
            ):
                self._record("filesystem_write", node.lineno)
            else:
                self._record("filesystem_read", node.lineno)
        if any(
            marker in name
            for marker in (
                "subprocess.",
                "os.system",
                "os.popen",
                "pty.spawn",
            )
        ):
            self._record("shell_execution", node.lineno)
            self._record("process_control", node.lineno)
        if any(
            marker in name
            for marker in (
                "requests.",
                "httpx.",
                "urllib.",
                "socket.",
                "aiohttp.",
            )
        ):
            self._record("network_access", node.lineno)
        if any(
            marker in name for marker in ("sqlite3.", "psycopg", "sqlalchemy", "pymongo", "redis.")
        ):
            self._record("database_access", node.lineno)
        if any(marker in name for marker in ("getenv", "keyring.", "secret", "credential")):
            self._record("credential_access", node.lineno)
        if name.endswith((".chmod", ".chown", ".setuid", ".setgid")):
            self._record("permission_change", node.lineno)
        if any(marker in name for marker in ("crontab", "schedule.", "systemd", "launchctl")):
            self._record("persistence", node.lineno)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if _qualified_name(node.value).casefold() == "os.environ":
            self._record("credential_access", node.lineno)
        self.generic_visit(node)


def python_capabilities(
    path: Path, relative_path: str
) -> dict[str, tuple[tuple[str, ...], tuple[str, ...]]]:
    """Return handler -> (capabilities, evidence locations) for valid Python."""

    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return {}
    visitor = _CapabilityVisitor(relative_path)
    visitor.visit(tree)
    return {
        handler: (
            tuple(sorted(visitor.capabilities[handler])),
            tuple(sorted(visitor.evidence[handler])),
        )
        for handler in sorted(visitor.capabilities)
    }


def python_capability_observations(
    path: Path, relative_path: str
) -> tuple[tuple[str, str, int], ...]:
    """Return precise (capability, handler, line) observations for valid Python."""

    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (OSError, SyntaxError):
        return ()
    visitor = _CapabilityVisitor(relative_path)
    visitor.visit(tree)
    return tuple(
        (capability, handler, int(location.rpartition(":")[2]))
        for handler in sorted(visitor.capability_evidence)
        for capability in sorted(visitor.capability_evidence[handler])
        for location in sorted(visitor.capability_evidence[handler][capability])
    )
