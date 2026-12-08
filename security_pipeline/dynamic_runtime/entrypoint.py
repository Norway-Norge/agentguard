"""Resolve structured MCP entrypoints and conservative transport evidence."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path, PurePosixPath
from typing import Literal

from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    TransportEvidence,
    TransportProofLevel,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import StructuredEntrypoint
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import McpRepositoryScanReport


class UnsupportedTransportError(RuntimeError):
    pass


class TransportDiscoveryError(RuntimeError):
    pass


class McpTransport(StrEnum):
    STDIO = "stdio"
    LEGACY_SSE = "sse"
    STREAMABLE_HTTP = "streamable-http"
    UNKNOWN = "unknown"


class ExecutionContractKind(StrEnum):
    PYTHON_SCRIPT = "python_script"
    PYTHON_ASGI = "python_asgi"
    NODE_SCRIPT = "node_script"
    GO_SCRIPT = "go_script"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ExecutionContract:
    kind: ExecutionContractKind
    entrypoint: StructuredEntrypoint
    target_name: str | None = None
    proof_level: str = "unresolved"
    evidence_chain: tuple[str, ...] = ()
    resolution_method: str = "static_analysis"
    introspection_candidates: tuple[str, ...] = ()


@dataclass(frozen=True)
class TransportResolution:
    transport: McpTransport
    proof_level: TransportProofLevel
    evidence: tuple[TransportEvidence, ...]


_TRANSPORT_BY_LITERAL = {
    "stdio": McpTransport.STDIO,
    "sse": McpTransport.LEGACY_SSE,
    "streamable-http": McpTransport.STREAMABLE_HTTP,
    "streamable_http": McpTransport.STREAMABLE_HTTP,
    "http": McpTransport.STREAMABLE_HTTP,
}
_PROOF_RANK = {
    TransportProofLevel.UNRESOLVED: 0,
    TransportProofLevel.INFERRED: 1,
    TransportProofLevel.CORROBORATED: 2,
    TransportProofLevel.PROVEN_STATIC: 3,
    TransportProofLevel.CONFLICTED: 4,
}


def _attribute_parts(node: ast.expr) -> tuple[str, ...]:
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    return tuple(reversed(parts))


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id
    return ".".join(_attribute_parts(node.func))


def _line_location(entrypoint: StructuredEntrypoint, line: int) -> str:
    return f"{entrypoint.entrypoint}:{max(1, line)}"


def _evidence(
    *,
    entrypoint: StructuredEntrypoint,
    transport: str,
    proof: TransportProofLevel,
    source_kind: str,
    line: int,
    summary: str,
) -> TransportEvidence:
    return TransportEvidence(
        transport=transport,
        proof_level=proof,
        source_kind=source_kind,
        location=_line_location(entrypoint, line),
        summary=summary,
    )


def _python_transport_evidence(
    content: str,
    entrypoint: StructuredEntrypoint,
) -> tuple[TransportEvidence, ...]:
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return ()

    unreachable: set[int] = set()
    for conditional in (node for node in ast.walk(tree) if isinstance(node, ast.If)):
        if isinstance(conditional.test, ast.Constant) and isinstance(conditional.test.value, bool):
            inactive = conditional.orelse if conditional.test.value else conditional.body
            for statement in inactive:
                unreachable.update(id(node) for node in ast.walk(statement))

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if id(node) in unreachable:
            continue
        if isinstance(node, ast.ImportFrom) and node.module:
            for imported in node.names:
                aliases[imported.asname or imported.name] = f"{node.module}.{imported.name}"
        elif isinstance(node, ast.Import):
            for imported in node.names:
                aliases[imported.asname or imported.name.split(".")[0]] = imported.name

    def qualified(name: str) -> str:
        first, separator, rest = name.partition(".")
        base = aliases.get(first, first)
        return f"{base}.{rest}" if separator else base

    server_symbols: set[str] = set()
    transport_symbols: dict[str, str] = {}
    wrapper_transports: dict[str, set[str]] = {}
    called_wrappers: set[str] = set()

    for statement in tree.body:
        if isinstance(statement, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            continue
        for node in ast.walk(statement):
            if id(node) in unreachable:
                continue
            if isinstance(node, ast.Call):
                called = _call_name(node)
                called_wrappers.add(called.split(".")[-1])
            if not isinstance(node, (ast.Assign, ast.AnnAssign)):
                continue
            value = node.value
            if not isinstance(value, ast.Call):
                continue
            targets = (
                tuple(item.id for item in node.targets if isinstance(item, ast.Name))
                if isinstance(node, ast.Assign)
                else (node.target.id,)
                if isinstance(node.target, ast.Name)
                else ()
            )
            constructor = qualified(_call_name(value)).casefold()
            if constructor.endswith((".fastmcp", ".server")) or constructor in {
                "fastmcp",
                "server",
            }:
                server_symbols.update(targets)
            if "stdioservertransport" in constructor or constructor.endswith(".stdio_server"):
                transport_symbols.update({target: McpTransport.STDIO for target in targets})
            elif "sseservertransport" in constructor:
                transport_symbols.update({target: McpTransport.LEGACY_SSE for target in targets})
            elif "streamablehttp" in constructor:
                transport_symbols.update(
                    {target: McpTransport.STREAMABLE_HTTP for target in targets}
                )

    for function in (
        node for node in tree.body if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ):
        kinds: set[str] = set()
        for node in ast.walk(function):
            if id(node) in unreachable:
                continue
            if not isinstance(node, ast.Call):
                continue
            called = qualified(_call_name(node)).casefold()
            if called.endswith(".stdio_server") or "stdioservertransport" in called:
                kinds.add(McpTransport.STDIO)
            if "sseservertransport" in called:
                kinds.add(McpTransport.LEGACY_SSE)
            if "streamablehttp" in called:
                kinds.add(McpTransport.STREAMABLE_HTTP)
        if kinds:
            wrapper_transports[function.name] = kinds

    results: list[TransportEvidence] = []
    active_string_literals = {
        node.value
        for node in ast.walk(tree)
        if id(node) not in unreachable
        and isinstance(node, ast.Constant)
        and isinstance(node.value, str)
    }
    has_asgi_post_handler = False
    asgi_post_paths: set[str] = set()
    for function in (
        node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    ):
        if id(function) in unreachable:
            continue
        for decorator in function.decorator_list:
            call = decorator if isinstance(decorator, ast.Call) else None
            target = call.func if call else decorator
            name = (
                target.id if isinstance(target, ast.Name) else ".".join(_attribute_parts(target))
            ).casefold()
            if name.endswith(".post"):
                has_asgi_post_handler = True
                if (
                    call is not None
                    and call.args
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)
                ):
                    asgi_post_paths.add(call.args[0].value.rstrip("/") or "/")
                break
            if not name.endswith((".route", ".api_route")) or call is None:
                continue
            methods = next(
                (keyword.value for keyword in call.keywords if keyword.arg == "methods"),
                None,
            )
            if isinstance(methods, ast.List | ast.Tuple) and any(
                isinstance(item, ast.Constant)
                and isinstance(item.value, str)
                and item.value.casefold() == "post"
                for item in methods.elts
            ):
                has_asgi_post_handler = True
                if (
                    call.args
                    and isinstance(call.args[0], ast.Constant)
                    and isinstance(call.args[0].value, str)
                ):
                    asgi_post_paths.add(call.args[0].value.rstrip("/") or "/")
                break
        if has_asgi_post_handler:
            break

    mcp_method_family = {"initialize", "tools/list", "tools/call"}
    if has_asgi_post_handler and mcp_method_family.issubset(active_string_literals):
        proven_streamable_http = "/mcp" in asgi_post_paths
        results.append(
            _evidence(
                entrypoint=entrypoint,
                transport=(
                    McpTransport.STREAMABLE_HTTP
                    if proven_streamable_http
                    else McpTransport.UNKNOWN
                ),
                proof=(
                    TransportProofLevel.PROVEN_STATIC
                    if proven_streamable_http
                    else TransportProofLevel.INFERRED
                ),
                source_kind="python_ast",
                line=1,
                summary=(
                    "ASGI /mcp POST handler implements the MCP initialize, tools/list, "
                    "and tools/call method family"
                    if proven_streamable_http
                    else "ASGI POST handler references the MCP initialize, tools/list, "
                    "and tools/call method family; transport still requires discovery"
                ),
            )
        )
    for node in ast.walk(tree):
        if id(node) in unreachable:
            continue
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "stdin"
            and isinstance(node.value, ast.Name)
            and qualified(node.value.id).casefold() == "sys"
        ):
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.STDIO,
                    proof=TransportProofLevel.INFERRED,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="Python source reads stdin; MCP framing still requires discovery",
                )
            )
        if isinstance(node, ast.Name):
            resolved = qualified(node.id).casefold()
            if resolved.endswith(".stdio_server"):
                results.append(
                    _evidence(
                        entrypoint=entrypoint,
                        transport=McpTransport.STDIO,
                        proof=TransportProofLevel.INFERRED,
                        source_kind="python_ast",
                        line=node.lineno,
                        summary="Python source references the MCP stdio server primitive",
                    )
                )
        if not isinstance(node, ast.Call):
            continue
        raw_name = _call_name(node)
        called = qualified(raw_name).casefold()
        final_name = raw_name.split(".")[-1]
        if final_name in called_wrappers and final_name in wrapper_transports:
            for transport in wrapper_transports[final_name]:
                results.append(
                    _evidence(
                        entrypoint=entrypoint,
                        transport=transport,
                        proof=TransportProofLevel.CORROBORATED,
                        source_kind="python_ast",
                        line=node.lineno,
                        summary=f"invoked wrapper {final_name} reaches an MCP transport primitive",
                    )
                )
        if called.endswith(".stdio_server") or "stdioservertransport" in called:
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.STDIO,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="Python AST constructs an MCP stdio transport",
                )
            )
        if "sseservertransport" in called:
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.LEGACY_SSE,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="Python AST constructs an MCP SSE transport",
                )
            )
        if "streamablehttp" in called:
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.STREAMABLE_HTTP,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="Python AST constructs an MCP Streamable HTTP transport",
                )
            )
        if isinstance(node.func, ast.Attribute) and node.func.attr == "connect" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Name) and first.id in transport_symbols:
                results.append(
                    _evidence(
                        entrypoint=entrypoint,
                        transport=transport_symbols[first.id],
                        proof=TransportProofLevel.PROVEN_STATIC,
                        source_kind="python_ast",
                        line=node.lineno,
                        summary="MCP server connects to a statically resolved transport object",
                    )
                )
        if not isinstance(node.func, ast.Attribute):
            continue
        owner_parts = _attribute_parts(node.func.value)
        owner = owner_parts[-1] if owner_parts else ""
        async_transport = {
            "run_stdio_async": McpTransport.STDIO,
            "run_sse_async": McpTransport.LEGACY_SSE,
            "run_streamable_http_async": McpTransport.STREAMABLE_HTTP,
        }.get(node.func.attr)
        if async_transport is not None and (
            owner in server_symbols or owner.casefold() in {"mcp", "server"}
        ):
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=async_transport,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary=(
                        "MCP server async runner explicitly selects "
                        f"{async_transport}"
                    ),
                )
            )
        if node.func.attr == "run" and (
            owner in server_symbols or owner.casefold() in {"mcp", "server"}
        ):
            literal = next(
                (
                    keyword.value.value
                    for keyword in node.keywords
                    if keyword.arg == "transport"
                    and isinstance(keyword.value, ast.Constant)
                    and isinstance(keyword.value.value, str)
                ),
                None,
            )
            selected_transport: McpTransport | None = (
                _TRANSPORT_BY_LITERAL.get(literal.casefold()) if literal else None
            )
            if selected_transport is None and literal is None:
                selected_transport = McpTransport.STDIO
            if selected_transport:
                results.append(
                    _evidence(
                        entrypoint=entrypoint,
                        transport=selected_transport,
                        proof=TransportProofLevel.PROVEN_STATIC,
                        source_kind="python_ast",
                        line=node.lineno,
                        summary=(
                            "FastMCP run uses its documented default stdio transport"
                            if literal is None
                            else f"FastMCP run explicitly selects {selected_transport}"
                        ),
                    )
                )
        if node.func.attr in {"sse_app"} and (
            owner in server_symbols or owner.casefold() in {"mcp", "server"}
        ):
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.LEGACY_SSE,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="FastMCP exposes its SSE application",
                )
            )
        if node.func.attr in {"http_app", "streamable_http_app"} and (
            owner in server_symbols or owner.casefold() in {"mcp", "server"}
        ):
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=McpTransport.STREAMABLE_HTTP,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="python_ast",
                    line=node.lineno,
                    summary="FastMCP exposes its Streamable HTTP application",
                )
            )
    return tuple(results)


def _node_transport_evidence(
    content: str,
    entrypoint: StructuredEntrypoint,
) -> tuple[TransportEvidence, ...]:
    results: list[TransportEvidence] = []
    aliases: dict[str, str] = {}
    for match in re.finditer(
        r"\b(StdioServerTransport|SSEServerTransport|"
        r"StreamableHTTPServerTransport)\s+as\s+([A-Za-z_$][\w$]*)",
        content,
    ):
        aliases[match.group(2)] = match.group(1)
    for match in re.finditer(
        r"\b(StdioServerTransport|SSEServerTransport|"
        r"StreamableHTTPServerTransport)\s*:\s*([A-Za-z_$][\w$]*)",
        content,
    ):
        aliases[match.group(2)] = match.group(1)
    for match in re.finditer(r"\bprocess\s*\.\s*stdin\b", content, re.IGNORECASE):
        results.append(
            _evidence(
                entrypoint=entrypoint,
                transport=McpTransport.STDIO,
                proof=TransportProofLevel.INFERRED,
                source_kind="node_source",
                line=content.count("\n", 0, match.start()) + 1,
                summary="Node source reads stdin; MCP framing still requires discovery",
            )
        )
    definitions: tuple[tuple[McpTransport, str, str], ...] = (
        (
            McpTransport.STDIO,
            r"\b(?:new\s+)?(?:\w+\.)?StdioServerTransport\s*\(",
            "Node source constructs an MCP stdio transport",
        ),
        (
            McpTransport.LEGACY_SSE,
            r"\b(?:new\s+)?(?:\w+\.)?SSEServerTransport\s*\(",
            "Node source constructs an MCP SSE transport",
        ),
        (
            McpTransport.STREAMABLE_HTTP,
            r"\b(?:new\s+)?(?:\w+\.)?StreamableHTTPServerTransport\s*\(",
            "Node source constructs an MCP Streamable HTTP transport",
        ),
    )
    definitions = tuple(
        (
            transport,
            pattern
            + "".join(
                f"|\\bnew\\s+{re.escape(alias)}\\s*\\("
                for alias, original in aliases.items()
                if original.casefold()
                in {
                    McpTransport.STDIO: "stdioservertransport",
                    McpTransport.LEGACY_SSE: "sseservertransport",
                    McpTransport.STREAMABLE_HTTP: "streamablehttpservertransport",
                }[transport]
            ),
            summary,
        )
        for transport, pattern, summary in definitions
    )
    for transport, pattern, summary in definitions:
        for match in re.finditer(pattern, content, re.IGNORECASE):
            suffix = content[match.end() : match.end() + 800]
            proof = (
                TransportProofLevel.PROVEN_STATIC
                if re.search(r"\.connect\s*\(", content[max(0, match.start() - 800) :], re.I)
                else TransportProofLevel.CORROBORATED
            )
            if "connect" not in suffix.casefold() and proof is TransportProofLevel.PROVEN_STATIC:
                proof = TransportProofLevel.CORROBORATED
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=transport,
                    proof=proof,
                    source_kind="node_source",
                    line=content.count("\n", 0, match.start()) + 1,
                    summary=summary,
                )
            )
    return tuple(results)


def _go_transport_evidence(
    content: str,
    entrypoint: StructuredEntrypoint,
) -> tuple[TransportEvidence, ...]:
    """Resolve Go MCP transports from framework constructors without executing code."""

    definitions: tuple[tuple[McpTransport, str, str], ...] = (
        (
            McpTransport.STDIO,
            r"\b(?:New)?Stdio(?:Server|ServerTransport)?\s*\(|\bServeStdio\s*\(",
            "Go source constructs an MCP stdio transport",
        ),
        (
            McpTransport.LEGACY_SSE,
            r"\bNewSSEServer\s*\(",
            "Go source constructs an MCP SSE transport",
        ),
        (
            McpTransport.STREAMABLE_HTTP,
            r"\bNewStreamableHTTPServer\s*\(|\bStreamableHTTP\w*\s*\{",
            "Go source constructs an MCP Streamable HTTP transport",
        ),
    )
    results: list[TransportEvidence] = []
    for transport, pattern, summary in definitions:
        for match in re.finditer(pattern, content, re.IGNORECASE):
            results.append(
                _evidence(
                    entrypoint=entrypoint,
                    transport=transport,
                    proof=TransportProofLevel.PROVEN_STATIC,
                    source_kind="go_source",
                    line=content.count("\n", 0, match.start()) + 1,
                    summary=summary,
                )
            )
    return tuple(results)


def _configuration_evidence(
    repository: McpRepositoryScanReport | None,
    server_id: str | None,
    entrypoint: StructuredEntrypoint,
) -> tuple[TransportEvidence, ...]:
    if repository is None or not server_id:
        return ()
    deployment = next(
        (item.deployment for item in repository.server_results if item.server_id == server_id),
        None,
    )
    if deployment is None:
        return ()
    results: list[TransportEvidence] = []
    for configuration in deployment.configurations:
        values = tuple(value.replace("\\", "/") for value in configuration.args)
        if entrypoint.entrypoint not in values and not any(
            value.endswith(f"/{entrypoint.entrypoint}") for value in values
        ):
            continue
        if configuration.url:
            lowered = configuration.url.casefold()
            transport = (
                McpTransport.LEGACY_SSE if "sse" in lowered else McpTransport.STREAMABLE_HTTP
            )
            summary = "MCP deployment configuration declares a network URL"
        elif configuration.command:
            transport = McpTransport.STDIO
            summary = "MCP deployment configuration declares a command/argv stdio server"
        else:
            continue
        results.append(
            TransportEvidence(
                transport=transport,
                proof_level=TransportProofLevel.PROVEN_STATIC,
                source_kind="configuration",
                location=configuration.source_file,
                summary=summary,
            )
        )
    return tuple(results)


def _local_import_paths(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    content: str,
) -> tuple[Path, ...]:
    current = source_root / entrypoint.entrypoint
    candidates: set[Path] = set()
    if entrypoint.runtime == "python":
        try:
            tree = ast.parse(content)
        except SyntaxError:
            return ()
        called_roots: set[str] = set()
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            parts = _attribute_parts(node.func)
            if isinstance(node.func, ast.Name):
                called_roots.add(node.func.id)
            elif parts:
                called_roots.add(parts[0])
        for node in ast.walk(tree):
            module: str | None = None
            bound_names: set[str] = set()
            if isinstance(node, ast.ImportFrom) and node.module:
                module = node.module
                bound_names = {item.asname or item.name for item in node.names}
                base = current.parent if node.level else source_root
            elif isinstance(node, ast.Import):
                for item in node.names:
                    bound = item.asname or item.name.split(".")[0]
                    if bound not in called_roots:
                        continue
                    relative = Path(*item.name.split("."))
                    for candidate in (
                        source_root / relative.with_suffix(".py"),
                        source_root / relative / "__init__.py",
                    ):
                        candidates.add(candidate)
                continue
            else:
                continue
            if not bound_names.intersection(called_roots):
                continue
            relative = Path(*module.split("."))
            for candidate in (
                base / relative.with_suffix(".py"),
                base / relative / "__init__.py",
            ):
                candidates.add(candidate)
    else:
        for match in re.finditer(
            r"\b(?:from\s+|import\s+|require\s*\()\s*"
            r"['\"](\.{1,2}/[^'\"]+)['\"]",
            content,
        ):
            value = match.group(1)
            path = (current.parent / value).resolve()
            candidates.add(path)
            if not path.suffix:
                candidates.add(path.with_suffix(".js"))
                candidates.add(path / "index.js")
    root = source_root.resolve()
    safe: list[Path] = []
    for candidate in candidates:
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.is_file() and resolved != current.resolve():
            safe.append(resolved)
    return tuple(sorted(set(safe)))


def _direct_import_transport_evidence(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    content: str,
) -> tuple[TransportEvidence, ...]:
    results: list[TransportEvidence] = []
    for imported in _local_import_paths(source_root, entrypoint, content)[:4]:
        try:
            imported_content = imported.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            continue
        relative = imported.relative_to(source_root).as_posix()
        imported_entrypoint = StructuredEntrypoint(
            runtime=entrypoint.runtime,
            entrypoint=relative,
        )
        results.extend(
            _node_transport_evidence(imported_content, imported_entrypoint)
            if entrypoint.runtime == "node"
            else _python_transport_evidence(imported_content, imported_entrypoint)
        )
    return tuple(results)


def resolve_transport(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    *,
    repository: McpRepositoryScanReport | None = None,
    server_id: str | None = None,
) -> TransportResolution:
    path = source_root / entrypoint.entrypoint
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return TransportResolution(
            transport=McpTransport.UNKNOWN,
            proof_level=TransportProofLevel.UNRESOLVED,
            evidence=(),
        )
    source_evidence = (
        _node_transport_evidence(content, entrypoint)
        if entrypoint.runtime == "node"
        else _go_transport_evidence(content, entrypoint)
        if entrypoint.runtime == "go"
        else _python_transport_evidence(content, entrypoint)
    )
    source_evidence = (
        *source_evidence,
        *(
            _direct_import_transport_evidence(source_root, entrypoint, content)
            if entrypoint.runtime in {"python", "node"}
            else ()
        ),
    )
    evidence = tuple(
        sorted(
            {
                (
                    item.transport,
                    item.proof_level,
                    item.source_kind,
                    item.location,
                    item.summary,
                ): item
                for item in (
                    *source_evidence,
                    *_configuration_evidence(repository, server_id, entrypoint),
                )
            }.values(),
            key=lambda item: (
                item.location,
                item.transport,
                item.proof_level,
                item.summary,
            ),
        )
    )
    concrete = {item.transport for item in evidence if item.transport != McpTransport.UNKNOWN}
    if len(concrete) > 1:
        return TransportResolution(
            transport=McpTransport.UNKNOWN,
            proof_level=TransportProofLevel.INFERRED,
            evidence=evidence,
        )
    if not concrete:
        return TransportResolution(
            transport=McpTransport.UNKNOWN,
            proof_level=(
                max(
                    (item.proof_level for item in evidence),
                    key=lambda item: _PROOF_RANK[item],
                )
                if evidence
                else TransportProofLevel.UNRESOLVED
            ),
            evidence=evidence,
        )
    transport = McpTransport(next(iter(concrete)))
    matching = tuple(item for item in evidence if item.transport == transport.value)
    kinds = {item.source_kind for item in matching}
    proof = max((item.proof_level for item in matching), key=lambda item: _PROOF_RANK[item])
    if len(kinds) > 1 and _PROOF_RANK[proof] < _PROOF_RANK[TransportProofLevel.CORROBORATED]:
        proof = TransportProofLevel.CORROBORATED
    return TransportResolution(transport=transport, proof_level=proof, evidence=evidence)


def detect_entrypoint_transport(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> str:
    """Compatibility wrapper for existing callers."""

    return resolve_transport(source_root, entrypoint).transport


def _is_network_listener_call(name: str) -> bool:
    return name.casefold().endswith(
        (
            "uvicorn.run",
            ".serve",
            ".serve_forever",
            "serve_forever",
            ".run_server",
            ".run_app",
            ".listen",
            "listen",
            ".bind",
            "bind",
            "httpserver",
            "threadinghttpserver",
        )
    )


def has_network_listener_hint(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> bool:
    """Identify only a generic listener hint; this is not MCP transport proof."""

    path = source_root / entrypoint.entrypoint
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return False
    if entrypoint.runtime == "node":
        return bool(
            re.search(
                r"\b(?:listen|createServer)\s*\(|\b(?:express|http|https)\s*\(",
                content,
                re.IGNORECASE,
            )
        )
    if entrypoint.runtime == "go":
        return bool(
            re.search(
                r"\b(?:NewSSEServer|NewStreamableHTTPServer|ListenAndServe)\s*\(|"
                r"\.Start\s*\(\s*[\"'`]?:?\d+",
                content,
                re.IGNORECASE,
            )
        )
    try:
        tree = ast.parse(content)
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if _is_network_listener_call(_call_name(node)):
            return True
    return False


def scanner_adapter_eligible(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> bool:
    if entrypoint.runtime != "python":
        return False
    path = source_root / entrypoint.entrypoint
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return False
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for imported in node.names:
                aliases[imported.asname or imported.name] = f"{node.module}.{imported.name}"
        elif isinstance(node, ast.Import):
            for imported in node.names:
                aliases[imported.asname or imported.name.split(".")[0]] = imported.name
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = _call_name(node)
        first, separator, rest = called.partition(".")
        qualified = aliases.get(first, first)
        if separator:
            qualified = f"{qualified}.{rest}"
        if qualified.casefold().endswith(".fastmcp") or qualified.casefold() == "fastmcp":
            return True
    return False


def _python_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for imported in node.names:
                aliases[imported.asname or imported.name] = f"{node.module}.{imported.name}"
        elif isinstance(node, ast.Import):
            for imported in node.names:
                aliases[imported.asname or imported.name.split(".")[0]] = imported.name
    return aliases


def _qualified_call_name(node: ast.Call, aliases: dict[str, str]) -> str:
    called = _call_name(node)
    first, separator, rest = called.partition(".")
    qualified = aliases.get(first, first)
    return f"{qualified}.{rest}" if separator else qualified


_ASGI_CONSTRUCTORS = {
    "fastapi.fastapi",
    "starlette.applications.starlette",
    "starlette.starlette",
}


def _local_python_module(
    source_root: Path,
    current: Path,
    module: str | None,
    *,
    level: int = 0,
) -> Path | None:
    if level:
        base = current.parent
        for _ in range(max(0, level - 1)):
            base = base.parent
    else:
        base = source_root
    parts = tuple(item for item in (module or "").split(".") if item)
    candidates = (
        base.joinpath(*parts).with_suffix(".py"),
        base.joinpath(*parts, "__init__.py"),
    )
    root = source_root.resolve()
    for candidate in candidates:
        resolved = candidate.resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            continue
        if resolved.is_file():
            return resolved
    return None


def _local_import_bindings(
    source_root: Path,
    path: Path,
    tree: ast.Module,
) -> tuple[dict[str, tuple[Path, str]], dict[str, Path]]:
    symbols: dict[str, tuple[Path, str]] = {}
    modules: dict[str, Path] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom):
            module_path = _local_python_module(
                source_root,
                path,
                node.module,
                level=node.level,
            )
            if module_path is None:
                continue
            for imported in node.names:
                if imported.name != "*":
                    symbols[imported.asname or imported.name] = (
                        module_path,
                        imported.name,
                    )
        elif isinstance(node, ast.Import):
            for imported in node.names:
                module_path = _local_python_module(source_root, path, imported.name)
                if module_path is not None:
                    modules[imported.asname or imported.name.split(".")[0]] = module_path
    return symbols, modules


def _module_tree(path: Path) -> ast.Module | None:
    try:
        parsed = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return None
    return parsed


def _function_returns_asgi(
    source_root: Path,
    path: Path,
    function_name: str,
    *,
    depth: int,
    seen: frozenset[tuple[Path, str]],
) -> tuple[bool, tuple[str, ...]]:
    if depth > 6:
        return False, ()
    identity = (path.resolve(), function_name)
    if identity in seen:
        return False, ()
    tree = _module_tree(path)
    if tree is None:
        return False, ()
    function = next(
        (
            item
            for item in tree.body
            if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef)
            and item.name == function_name
        ),
        None,
    )
    if function is None:
        return False, ()
    bindings: dict[str, ast.expr] = {}
    returns: list[ast.expr] = []

    class ReturnFlow(ast.NodeVisitor):
        def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
            if node is function:
                self.generic_visit(node)

        def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
            if node is function:
                self.generic_visit(node)

        def visit_Lambda(self, node: ast.Lambda) -> None:
            return

        def visit_Assign(self, node: ast.Assign) -> None:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    bindings[target.id] = node.value
            self.generic_visit(node)

        def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
            if isinstance(node.target, ast.Name) and node.value is not None:
                bindings[node.target.id] = node.value
            self.generic_visit(node)

        def visit_Return(self, node: ast.Return) -> None:
            if node.value is not None:
                returns.append(node.value)

    ReturnFlow().visit(function)
    if not returns:
        return False, ()
    next_seen = seen | {identity}
    chains: list[str] = []
    for expression in returns:
        resolved, chain = _expression_returns_asgi(
            source_root,
            path,
            tree,
            expression,
            bindings=bindings,
            depth=depth + 1,
            seen=next_seen,
        )
        if not resolved:
            return False, ()
        chains.extend(chain)
    marker = f"{path.relative_to(source_root).as_posix()}:{function_name}"
    return True, (marker, *tuple(dict.fromkeys(chains)))


def _expression_returns_asgi(
    source_root: Path,
    path: Path,
    tree: ast.Module,
    expression: ast.expr,
    *,
    bindings: dict[str, ast.expr],
    depth: int,
    seen: frozenset[tuple[Path, str]],
) -> tuple[bool, tuple[str, ...]]:
    if depth > 6:
        return False, ()
    if isinstance(expression, ast.Name) and expression.id in bindings:
        return _expression_returns_asgi(
            source_root,
            path,
            tree,
            bindings[expression.id],
            bindings=bindings,
            depth=depth + 1,
            seen=seen,
        )
    if not isinstance(expression, ast.Call):
        return False, ()
    aliases = _python_aliases(tree)
    qualified = _qualified_call_name(expression, aliases).casefold()
    if qualified in _ASGI_CONSTRUCTORS:
        return True, (qualified,)
    symbols, modules = _local_import_bindings(source_root, path, tree)
    called = _call_name(expression)
    first, separator, rest = called.partition(".")
    if not separator and first in symbols:
        module_path, symbol = symbols[first]
        return _function_returns_asgi(
            source_root,
            module_path,
            symbol,
            depth=depth + 1,
            seen=seen,
        )
    if separator and first in modules and rest and "." not in rest:
        return _function_returns_asgi(
            source_root,
            modules[first],
            rest,
            depth=depth + 1,
            seen=seen,
        )
    local_function = next(
        (
            item.name
            for item in tree.body
            if isinstance(item, ast.FunctionDef | ast.AsyncFunctionDef) and item.name == called
        ),
        None,
    )
    if local_function is not None:
        return _function_returns_asgi(
            source_root,
            path,
            local_function,
            depth=depth + 1,
            seen=seen,
        )
    return False, ()


def _python_asgi_targets(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> tuple[dict[str, tuple[str, ...]], set[str], bool]:
    path = source_root / entrypoint.entrypoint
    tree = _module_tree(path)
    if tree is None:
        return {}, set(), False
    aliases = _python_aliases(tree)
    candidates: dict[str, tuple[str, ...]] = {}
    unresolved: set[str] = set()
    starts_itself = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            qualified = _qualified_call_name(node, aliases)
            if _is_network_listener_call(qualified):
                starts_itself = True
        targets: tuple[ast.expr, ...] = ()
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets = tuple(node.targets)
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = (node.target,)
            value = node.value
        if not isinstance(value, ast.Call):
            continue
        resolved, chain = _expression_returns_asgi(
            source_root,
            path,
            tree,
            value,
            bindings={},
            depth=0,
            seen=frozenset(),
        )
        if not resolved:
            for target in targets:
                if isinstance(target, ast.Name):
                    unresolved.add(target.id)
            continue
        for target in targets:
            if isinstance(target, ast.Name):
                marker = f"{entrypoint.entrypoint}:{target.id}"
                candidates[target.id] = (marker, *chain)
    return candidates, unresolved - set(candidates), starts_itself


def resolve_execution_contract(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> ExecutionContract:
    if entrypoint.runtime == "node":
        return ExecutionContract(
            kind=ExecutionContractKind.NODE_SCRIPT,
            entrypoint=entrypoint,
            proof_level="proven_static",
        )
    if entrypoint.runtime == "go":
        return ExecutionContract(
            kind=ExecutionContractKind.GO_SCRIPT,
            entrypoint=entrypoint,
            proof_level="proven_static",
        )
    targets, unresolved, starts_itself = _python_asgi_targets(source_root, entrypoint)
    if starts_itself:
        return ExecutionContract(
            kind=ExecutionContractKind.PYTHON_SCRIPT,
            entrypoint=entrypoint,
            proof_level="proven_static",
            evidence_chain=(f"{entrypoint.entrypoint}:self_starting",),
            resolution_method="native_startup_analysis",
        )
    if len(targets) == 1:
        target_name, evidence_chain = next(iter(targets.items()))
        return ExecutionContract(
            kind=ExecutionContractKind.PYTHON_ASGI,
            entrypoint=entrypoint,
            target_name=target_name,
            proof_level="proven_static",
            evidence_chain=evidence_chain,
            resolution_method=(
                "local_factory_analysis"
                if any(not item.startswith(f"{entrypoint.entrypoint}:") for item in evidence_chain)
                else "direct_static_analysis"
            ),
        )
    if len(targets) > 1:
        return ExecutionContract(
            kind=ExecutionContractKind.UNKNOWN,
            entrypoint=entrypoint,
            proof_level="conflicted",
            evidence_chain=tuple(item for target in sorted(targets) for item in targets[target]),
            resolution_method="ambiguous_static_analysis",
        )
    if scanner_adapter_eligible(source_root, entrypoint):
        return ExecutionContract(
            kind=ExecutionContractKind.PYTHON_SCRIPT,
            entrypoint=entrypoint,
            proof_level="proven_static",
            evidence_chain=(f"{entrypoint.entrypoint}:fastmcp_instance",),
            resolution_method="fastmcp_static_analysis",
        )
    return ExecutionContract(
        kind=ExecutionContractKind.PYTHON_SCRIPT,
        entrypoint=entrypoint,
        proof_level="unresolved",
        resolution_method=("sandbox_introspection_available" if unresolved else "static_analysis"),
        introspection_candidates=tuple(sorted(unresolved)),
    )


def scanner_adapter_target_name(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
) -> str | None:
    """Resolve a uniquely deployed FastMCP object without importing target code."""
    if entrypoint.runtime != "python":
        return None
    path = source_root / entrypoint.entrypoint
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        return None

    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for imported in node.names:
                aliases[imported.asname or imported.name] = f"{node.module}.{imported.name}"
        elif isinstance(node, ast.Import):
            for imported in node.names:
                aliases[imported.asname or imported.name.split(".")[0]] = imported.name

    instances: set[str] = set()
    bindings: dict[str, str] = {}

    def root_name(expression: ast.expr) -> str | None:
        current = expression
        while isinstance(current, ast.Attribute):
            current = current.value
        if isinstance(current, ast.Call):
            return root_name(current.func)
        if isinstance(current, ast.Name):
            return bindings.get(current.id, current.id)
        return None

    for node in ast.walk(tree):
        targets: tuple[ast.expr, ...] = ()
        value: ast.expr | None = None
        if isinstance(node, ast.Assign):
            targets = tuple(node.targets)
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = (node.target,)
            value = node.value
        if value is None:
            continue
        if isinstance(value, ast.Call):
            called = _call_name(value)
            first, separator, rest = called.partition(".")
            qualified = aliases.get(first, first)
            if separator:
                qualified = f"{qualified}.{rest}"
            if qualified.casefold().endswith(".fastmcp") or qualified.casefold() == "fastmcp":
                for target in targets:
                    if isinstance(target, ast.Name):
                        instances.add(target.id)
                continue
        source_name = root_name(value)
        if source_name in instances:
            for target in targets:
                if isinstance(target, ast.Name):
                    bindings[target.id] = source_name

    deployed: set[str] = set()
    server_methods = {
        "run",
        "run_sse_async",
        "run_streamable_http_async",
        "sse_app",
        "streamable_http_app",
    }
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Attribute) and node.func.attr.casefold() in server_methods:
            owner = root_name(node.func.value)
            if owner in instances:
                deployed.add(owner)
        called = _call_name(node)
        if called.casefold() in {"uvicorn.run", "hypercorn.asyncio.serve"} and node.args:
            owner = root_name(node.args[0])
            if owner in instances:
                deployed.add(owner)

    if len(deployed) == 1:
        return next(iter(deployed))
    if not deployed and len(instances) == 1:
        return next(iter(instances))
    return None


def discover_http_endpoint_hints(
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    transport: str,
) -> tuple[str, ...]:
    if transport not in {McpTransport.LEGACY_SSE, McpTransport.STREAMABLE_HTTP}:
        return ()
    path = source_root / entrypoint.entrypoint
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, SyntaxError):
        tree = None
    hints: set[str] = set()
    if tree is not None:
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            parts = _attribute_parts(node.func)
            callable_name = (
                node.func.id.casefold()
                if isinstance(node.func, ast.Name)
                else parts[-1].casefold()
                if parts
                else ""
            )
            if callable_name not in {"route", "mount", "sseservertransport"}:
                continue
            for argument in node.args[:1]:
                if (
                    isinstance(argument, ast.Constant)
                    and isinstance(argument.value, str)
                    and argument.value.startswith("/")
                    and len(argument.value) <= 256
                    and not any(token in argument.value for token in ("\x00", "\r", "\n"))
                ):
                    hints.add(argument.value)
    hints.add("/sse" if transport == McpTransport.LEGACY_SSE else "/mcp")
    return tuple(sorted(hints))


def resolve_entrypoint_candidates(
    repository: McpRepositoryScanReport,
    server_id: str,
) -> tuple[StructuredEntrypoint, ...]:
    deployment = next(
        (item.deployment for item in repository.server_results if item.server_id == server_id),
        None,
    )
    if deployment is None:
        raise ValueError("dynamic candidate server is absent from the repository report")

    candidates: dict[tuple[str, str, tuple[str, ...]], StructuredEntrypoint] = {}
    for configuration in deployment.configurations:
        values = tuple(value.replace("\\", "/") for value in configuration.args)
        for index, value in enumerate(values):
            suffix = PurePosixPath(value).suffix.casefold()
            if suffix not in {".py", ".js", ".go"}:
                continue
            structured = StructuredEntrypoint(
                runtime="python" if suffix == ".py" else "node" if suffix == ".js" else "go",
                entrypoint=value,
                args=values[index + 1 :],
            )
            candidates[(structured.runtime, structured.entrypoint, structured.args)] = structured
    for item in deployment.entrypoints:
        value = str(item)
        suffix = PurePosixPath(value).suffix.casefold()
        if suffix not in {".py", ".js", ".go"}:
            continue
        runtime: Literal["python", "node", "go"] = (
            "python" if suffix == ".py" else "node" if suffix == ".js" else "go"
        )
        if any(
            candidate.runtime == runtime and candidate.entrypoint == value
            for candidate in candidates.values()
        ):
            continue
        structured = StructuredEntrypoint(runtime=runtime, entrypoint=value)
        candidates[(structured.runtime, structured.entrypoint, ())] = structured
    return tuple(
        sorted(candidates.values(), key=lambda item: (item.entrypoint, item.runtime, item.args))
    )


def resolve_entrypoint(
    repository: McpRepositoryScanReport,
    server_id: str,
    *,
    preferred_source: str | None = None,
) -> StructuredEntrypoint:
    candidates = resolve_entrypoint_candidates(repository, server_id)
    if not candidates:
        raise ValueError("no supported Python, JavaScript, or Go entrypoint was discovered")
    if preferred_source:
        normalized = preferred_source.replace("\\", "/")
        exact = next((item for item in candidates if item.entrypoint == normalized), None)
        if exact is not None:
            return exact
        preferred_parent = PurePosixPath(normalized).parent
        same_directory = tuple(
            item for item in candidates if PurePosixPath(item.entrypoint).parent == preferred_parent
        )
        if len(same_directory) == 1:
            return same_directory[0]
    return candidates[0]
