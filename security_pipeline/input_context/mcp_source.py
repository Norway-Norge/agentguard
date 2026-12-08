"""MCP framework, object registration, handler, schema, and capability extraction."""

from __future__ import annotations

import ast
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.input_context.capabilities import python_capabilities
from agentshield.agentguard.security_pipeline.input_context.models import (
    AssetInventory,
    HandlerCapabilities,
    McpObjectKind,
    McpServerConfiguration,
    McpSourceContext,
    RegisteredMcpObject,
    ResolutionStatus,
    ToolDefinition,
)
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path, path_within_root


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _json_literal(node: ast.AST) -> JsonValue | None:
    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError):
        return None
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)):
        return [_json_literal(ast.Constant(item)) for item in value]
    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                continue
            if item is None or isinstance(item, (str, int, float, bool)):
                result[key] = item
        return result
    return str(value)


def _annotation_schema(annotation: ast.AST | None) -> dict[str, JsonValue]:
    if annotation is None:
        return {}
    rendered = ast.unparse(annotation)
    normalized = rendered.casefold()
    primitive = {
        "str": "string",
        "int": "integer",
        "float": "number",
        "bool": "boolean",
        "dict": "object",
        "list": "array",
        "none": "null",
    }
    if normalized in primitive:
        return {"type": primitive[normalized]}
    if normalized.startswith(("list[", "tuple[", "set[")):
        return {"type": "array"}
    if normalized.startswith(("dict[", "mapping[")):
        return {"type": "object"}
    if "|" in rendered or normalized.startswith("optional["):
        return {"type": "union", "pythonType": rendered}
    return {"pythonType": rendered}


def _function_schema(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> tuple[dict[str, JsonValue], dict[str, JsonValue], dict[str, JsonValue] | None]:
    positional = [*node.args.posonlyargs, *node.args.args]
    default_offset = len(positional) - len(node.args.defaults)
    properties: dict[str, JsonValue] = {}
    required: list[JsonValue] = []
    defaults: dict[str, JsonValue] = {}
    for index, argument in enumerate(positional):
        if argument.arg in {"self", "cls"}:
            continue
        properties[argument.arg] = _annotation_schema(argument.annotation)
        if index < default_offset:
            required.append(argument.arg)
        else:
            positional_default = node.args.defaults[index - default_offset]
            defaults[argument.arg] = _json_literal(positional_default)
    for argument, keyword_default in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True):
        properties[argument.arg] = _annotation_schema(argument.annotation)
        if keyword_default is None:
            required.append(argument.arg)
        else:
            defaults[argument.arg] = _json_literal(keyword_default)
    input_schema: dict[str, JsonValue] = {
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": False,
    }
    output_schema = _annotation_schema(node.returns) if node.returns is not None else None
    return input_schema, defaults, output_schema


def _decorator_registration(
    decorator: ast.AST,
) -> tuple[McpObjectKind, dict[str, ast.expr]] | None:
    call = decorator if isinstance(decorator, ast.Call) else None
    function = call.func if call is not None else decorator
    leaf = _qualified_name(function).split(".")[-1].casefold()
    if leaf not in {"tool", "resource", "prompt"}:
        return None
    kind = McpObjectKind(leaf)
    keywords = {item.arg: item.value for item in call.keywords if item.arg} if call else {}
    return kind, keywords


def _static_string(node: ast.AST | None, values: Mapping[str, str]) -> str | None:
    """Resolve bounded, side-effect-free string expressions without importing code."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _static_string(node.left, values)
        right = _static_string(node.right, values)
        return None if left is None or right is None else left + right
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for item in node.values:
            if isinstance(item, ast.FormattedValue):
                resolved = _static_string(item.value, values)
                # Runtime-only interpolation does not hide the surrounding static metadata.
                parts.append(resolved or "")
                continue
            resolved = _static_string(item, values)
            if resolved is None:
                return None
            parts.append(resolved)
        return "".join(parts)
    return None


def _module_string_values(tree: ast.Module) -> dict[str, str]:
    values: dict[str, str] = {}
    assignments = tuple(
        item
        for item in tree.body
        if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None
    )
    for _ in range(max(1, len(assignments))):
        changed = False
        for assignment in assignments:
            resolved = _static_string(assignment.value, values)
            if resolved is None:
                continue
            targets = (
                assignment.targets
                if isinstance(assignment, ast.Assign)
                else (assignment.target,)
            )
            for target in targets:
                if isinstance(target, ast.Name) and values.get(target.id) != resolved:
                    values[target.id] = resolved
                    changed = True
        if not changed:
            break
    return values


def _string_keyword(
    keywords: Mapping[str, ast.AST],
    name: str,
    fallback: str,
    values: Mapping[str, str],
) -> str:
    node = keywords.get(name)
    resolved = _static_string(node, values) if node is not None else None
    return resolved if resolved is not None else fallback


def _tool_annotations(keywords: Mapping[str, ast.AST]) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    raw_annotations = keywords.get("annotations")
    if raw_annotations is not None:
        parsed = _json_literal(raw_annotations)
        if isinstance(parsed, dict):
            result.update(parsed)
    for key, item in keywords.items():
        if key in {"name", "description", "annotations", "side_effects"}:
            continue
        value = _json_literal(item)
        if value is not None:
            result[key] = value
    return result


def _declared_side_effects(keywords: Mapping[str, ast.AST]) -> tuple[str, ...]:
    raw = keywords.get("side_effects")
    parsed = _json_literal(raw) if raw is not None else None
    if isinstance(parsed, str):
        return (parsed,)
    if isinstance(parsed, list):
        return tuple(sorted(str(item) for item in parsed))
    annotations = _tool_annotations(keywords)
    result: set[str] = set()
    if annotations.get("destructiveHint") is True:
        result.add("destructive")
    if annotations.get("readOnlyHint") is False:
        result.add("state_change")
    return tuple(sorted(result))


class _McpPythonExtractor(ast.NodeVisitor):
    def __init__(
        self,
        relative_path: str,
        capabilities: dict[str, Any],
        string_values: Mapping[str, str],
    ) -> None:
        self.relative_path = relative_path
        self.capabilities = capabilities
        self.string_values = string_values
        self.handlers: set[str] = set()
        self.objects: list[RegisteredMcpObject] = []
        self.tools: list[ToolDefinition] = []
        self.pending_calls: list[ast.Call] = []

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._function(node)
        self.generic_visit(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._function(node)
        self.generic_visit(node)

    def _function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.handlers.add(node.name)
        for decorator in node.decorator_list:
            registration = _decorator_registration(decorator)
            if registration is None:
                continue
            kind, keywords = registration
            name = _string_keyword(keywords, "name", node.name, self.string_values)
            description = _string_keyword(
                keywords,
                "description",
                ast.get_docstring(node) or "",
                self.string_values,
            )
            self.objects.append(
                RegisteredMcpObject(
                    kind=kind,
                    name=name,
                    description=description,
                    handler_symbol=node.name,
                    source_file=self.relative_path,
                    source_line=node.lineno,
                    resolution_status=ResolutionStatus.RESOLVED,
                )
            )
            if kind is McpObjectKind.TOOL:
                input_schema, defaults, output_schema = _function_schema(node)
                self.tools.append(
                    ToolDefinition(
                        name=name,
                        description=description,
                        input_schema=input_schema,
                        output_schema=output_schema,
                        annotations=_tool_annotations(keywords),
                        defaults=defaults,
                        declared_side_effects=_declared_side_effects(keywords),
                        handler_symbol=node.name,
                        source_file=self.relative_path,
                        source_line=node.lineno,
                        resolution_status=ResolutionStatus.RESOLVED,
                    )
                )

    def visit_Call(self, node: ast.Call) -> None:
        leaf = _qualified_name(node.func).split(".")[-1].casefold()
        if leaf in {"add_tool", "add_resource", "add_prompt", "register_tool"}:
            self.pending_calls.append(node)
        self.generic_visit(node)

    def finish(self) -> None:
        kind_by_call = {
            "add_tool": McpObjectKind.TOOL,
            "register_tool": McpObjectKind.TOOL,
            "add_resource": McpObjectKind.RESOURCE,
            "add_prompt": McpObjectKind.PROMPT,
        }
        existing = {(item.kind, item.handler_symbol) for item in self.objects}
        for call in self.pending_calls:
            leaf = _qualified_name(call.func).split(".")[-1].casefold()
            kind = kind_by_call[leaf]
            raw_handler = _qualified_name(call.args[0]) if call.args else ""
            handler: str | None = raw_handler or None
            if (kind, handler) in existing:
                continue
            keywords = {item.arg: item.value for item in call.keywords if item.arg}
            fallback_name = handler or f"unresolved_at_{call.lineno}"
            name = _string_keyword(keywords, "name", fallback_name, self.string_values)
            status = (
                ResolutionStatus.RESOLVED
                if handler is not None and handler in self.handlers
                else ResolutionStatus.UNRESOLVED
            )
            self.objects.append(
                RegisteredMcpObject(
                    kind=kind,
                    name=name,
                    handler_symbol=handler,
                    source_file=self.relative_path,
                    source_line=call.lineno,
                    resolution_status=status,
                )
            )
            if kind is McpObjectKind.TOOL:
                self.tools.append(
                    ToolDefinition(
                        name=name,
                        input_schema={
                            "type": "object",
                            "properties": {},
                            "required": [],
                            "additionalProperties": True,
                        },
                        handler_symbol=handler,
                        source_file=self.relative_path,
                        source_line=call.lineno,
                        resolution_status=status,
                    )
                )


def _frameworks(text: str) -> set[str]:
    lowered = text.casefold()
    result: set[str] = set()
    if "fastmcp" in lowered:
        result.add("fastmcp")
    if "from mcp" in lowered or "import mcp" in lowered:
        result.add("mcp_python_sdk")
    if "@server." in lowered or "server.call_tool" in lowered:
        result.add("mcp_official_server")
    return result


def _server_configurations(path: Path, relative_path: str) -> list[McpServerConfiguration]:
    if path.suffix.casefold() != ".json":
        return []
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []
    if not isinstance(payload, dict):
        return []
    servers = payload.get("mcpServers")
    if not isinstance(servers, dict):
        return []
    result: list[McpServerConfiguration] = []
    for name, raw in sorted(servers.items()):
        if not isinstance(raw, dict):
            continue
        args = raw.get("args", ())
        result.append(
            McpServerConfiguration(
                server_name=str(name),
                command=str(raw["command"]) if "command" in raw else None,
                args=tuple(str(item) for item in args) if isinstance(args, list) else (),
                url=str(raw["url"]) if "url" in raw else None,
                source_file=relative_path,
            )
        )
    return result


class McpSourceContextBuilder:
    def build(self, inventory: AssetInventory, isolated_root: Path) -> McpSourceContext:
        frameworks: set[str] = set()
        objects: list[RegisteredMcpObject] = []
        tools: list[ToolDefinition] = []
        capability_map: list[HandlerCapabilities] = []
        configurations: list[McpServerConfiguration] = []
        for asset in inventory.files:
            path = host_filesystem_path(path_within_root(isolated_root, asset.relative_path))
            configurations.extend(_server_configurations(path, asset.relative_path))
            if asset.language != "python":
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            frameworks.update(_frameworks(text))
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            capabilities = python_capabilities(path, asset.relative_path)
            extractor = _McpPythonExtractor(
                asset.relative_path,
                capabilities,
                _module_string_values(tree),
            )
            extractor.visit(tree)
            extractor.finish()
            objects.extend(extractor.objects)
            tools.extend(extractor.tools)
            capability_map.extend(
                HandlerCapabilities(
                    handler_symbol=handler,
                    capabilities=values[0],
                    evidence_locations=values[1],
                )
                for handler, values in capabilities.items()
                if handler != "<module>"
            )
        return McpSourceContext(
            target_hash=inventory.target_hash,
            frameworks=tuple(sorted(frameworks)),
            languages=tuple(
                sorted({asset.language for asset in inventory.files if asset.language != "unknown"})
            ),
            objects=tuple(
                sorted(objects, key=lambda item: (item.source_file, item.source_line, item.kind))
            ),
            tools=tuple(
                sorted(tools, key=lambda item: (item.source_file, item.source_line, item.name))
            ),
            handler_capabilities=tuple(
                sorted(
                    capability_map,
                    key=lambda item: (item.handler_symbol, item.evidence_locations),
                )
            ),
            server_configurations=tuple(
                sorted(configurations, key=lambda item: (item.source_file, item.server_name))
            ),
        )
