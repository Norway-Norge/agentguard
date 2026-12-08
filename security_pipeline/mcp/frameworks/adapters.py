"""Deterministic MCP registration adapters for Python, TypeScript, Go, and wrappers."""

from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import cast

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.security_pipeline.input_context.models import (
    McpObjectKind,
    ResolutionStatus,
    UnifiedInputContext,
)
from agentshield.agentguard.security_pipeline.input_context.safety import host_filesystem_path
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    FrameworkSignatureSummary,
    McpObjectBinding,
    McpSourceScanPlan,
    McpSourceUnit,
)

_STANDARD_SUMMARIES = (
    FrameworkSignatureSummary(
        framework="fastmcp",
        languages=("python",),
        registration_pattern=(
            r"@(?:(?P<server>[A-Za-z_]\w*)\.)?"
            r"(?P<kind>tool|resource|prompt)\s*(?:\([^)]*\))?"
        ),
        handler_pattern=r"(?:async\s+)?def\s+(?P<handler>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
    ),
    FrameworkSignatureSummary(
        framework="mcp_typescript_sdk",
        languages=("typescript", "javascript"),
        registration_pattern=(
            r"(?:(?P<server>[A-Za-z_$]\w*)\.)?"
            r"(?P<kind>tool|registerTool|setRequestHandler)\s*\("
            r"\s*[\"'`](?P<name>[^\"'`]+)[\"'`]"
        ),
        handler_pattern=(
            r"(?:async\s+)?(?:function\s+)?(?P<handler>[A-Za-z_$]\w*)?\s*"
            r"\((?P<params>[^)]*)\)\s*(?:=>|\{)"
        ),
    ),
    FrameworkSignatureSummary(
        framework="mcp_go_sdk",
        languages=("go",),
        registration_pattern=(
            r"(?:(?P<server>[A-Za-z_]\w*)\.)?"
            r"(?P<kind>AddTool|WithTool|HandleToolCall)\s*\("
            r"\s*[\"`](?P<name>[^\"`]+)[\"`]"
        ),
        handler_pattern=r"func\s+(?P<handler>[A-Za-z_]\w*)\s*\((?P<params>[^)]*)\)",
    ),
)

_CAPABILITIES = {
    "file_read": re.compile(r"(?:readFile|read_text|read_bytes|open\s*\()", re.I),
    "file_write": re.compile(
        r"(?:writeFile|write_text|write_bytes|unlink|rmSync|rmtree|"
        r"open\s*\([^)]*[wax+])",
        re.I,
    ),
    "state_write": re.compile(r"\.(?:delete|discard|pop|remove|splice)\s*\(", re.I),
    "shell": re.compile(r"(?:subprocess|os\.system|execFile|child_process|os/exec)", re.I),
    "network": re.compile(r"(?:requests\.|httpx\.|fetch\s*\(|axios\.|net/http)", re.I),
    "database": re.compile(r"(?:execute\s*\(|query\s*\(|sql\.|database/sql)", re.I),
    "credential": re.compile(r"(?:os\.environ|process\.env|keyring|credential|secret)", re.I),
    "process": re.compile(r"(?:subprocess|child_process|os/exec|process\.)", re.I),
    "privilege": re.compile(r"(?:chmod|chown|setuid|sudo|administrator)", re.I),
    "persistence": re.compile(r"(?:crontab|systemd|startup|authorized_keys|runonce)", re.I),
    "context": re.compile(r"(?:prompt|context|ToolResult|CallToolResult)", re.I),
}

_CONTEXT_CAPABILITY_MAP = {
    "filesystem_read": "file_read",
    "filesystem_write": "file_write",
    "shell_execution": "shell",
    "network_access": "network",
    "database_access": "database",
    "credential_access": "credential",
    "process_control": "process",
    "permission_change": "privilege",
    "persistence": "persistence",
    "context_access": "context",
    "state_write": "state_write",
}


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _registration_server_symbol(source_text: str, source_line: int) -> str | None:
    """Resolve the decorator owner nearest to one concrete registration."""

    lines = source_text.splitlines()
    index = max(0, min(len(lines) - 1, source_line - 1)) if lines else 0
    for candidate in range(index, max(-1, index - 6), -1):
        match = re.search(
            r"@(?P<server>[A-Za-z_$]\w*)\.(?:tool|resource|prompt)\b",
            lines[candidate],
        )
        if match is not None:
            return match.group("server")
        if candidate < index and lines[candidate].lstrip().startswith(("def ", "async def ")):
            break
    return None


def _balanced_call_slice(text: str, start: int) -> str:
    """Return one registration call so capabilities do not leak between handlers."""

    opening = text.find("(", start)
    if opening < 0:
        return text[start : start + 2_000]
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(opening, min(len(text), opening + 20_000)):
        character = text[index]
        if quote:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"', "`"}:
            quote = character
        elif character == "(":
            depth += 1
        elif character == ")":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start : start + 2_000]


def _parameters(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    result: list[str] = []
    for item in raw.split(","):
        candidate = item.strip().split(":", 1)[0].split()[0] if item.strip() else ""
        candidate = candidate.lstrip("*&")
        if candidate and candidate not in {"self", "cls", "ctx", "context"}:
            result.append(candidate)
    return tuple(result)


def _text_capabilities(text: str) -> tuple[str, ...]:
    return tuple(
        capability for capability, pattern in _CAPABILITIES.items() if pattern.search(text)
    )


def _normalize_capabilities(values: tuple[str, ...]) -> tuple[str, ...]:
    return tuple(sorted({_CONTEXT_CAPABILITY_MAP.get(item, item) for item in values}))


def _literal_dict(node: ast.AST | None) -> dict[str, JsonValue]:
    if node is None:
        return {}
    try:
        value = ast.literal_eval(node)
    except (ValueError, TypeError):
        return {}
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        return {}
    return cast(dict[str, JsonValue], value)


def _constant_string(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _symbol(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _function_parameters_from_ast(
    function: ast.FunctionDef | ast.AsyncFunctionDef | None,
) -> tuple[str, ...]:
    if function is None:
        return ()
    return tuple(
        item.arg
        for item in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)
        if item.arg not in {"self", "cls", "ctx", "context"}
    )


def _ast_qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _ast_qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _python_function_capabilities(
    function: ast.FunctionDef | ast.AsyncFunctionDef | None,
) -> tuple[str, ...]:
    if function is None:
        return ()
    result: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Subscript) and _ast_qualified_name(node.value) == "os.environ":
            result.add("credential")
        if not isinstance(node, ast.Call):
            continue
        name = _ast_qualified_name(node.func).casefold()
        if name in {"os.remove", "os.unlink", "shutil.rmtree"} or name.endswith(
            (".rmdir", ".unlink")
        ):
            result.add("file_write")
        if name.endswith((".delete", ".discard", ".pop", ".remove", ".splice")):
            result.add("state_write")
        if name == "open" or name.endswith(
            (".open", ".read_text", ".read_bytes", ".write_text", ".write_bytes")
        ):
            mode_node = (
                node.args[1]
                if len(node.args) > 1
                else next((item.value for item in node.keywords if item.arg == "mode"), None)
            )
            mode = mode_node.value if isinstance(mode_node, ast.Constant) else ""
            if name.endswith((".write_text", ".write_bytes")) or (
                isinstance(mode, str) and any(flag in mode for flag in "wax+")
            ):
                result.add("file_write")
            else:
                result.add("file_read")
        if any(marker in name for marker in ("subprocess.", "os.system", "os.popen")):
            result.update(("shell", "process"))
        if any(
            marker in name for marker in ("requests.", "httpx.", "urllib.", "socket.", "aiohttp.")
        ):
            result.add("network")
        if name.endswith((".execute", ".executemany")) or any(
            marker in name for marker in ("sqlite3.", "psycopg", "sqlalchemy", "pymongo")
        ):
            result.add("database")
        if any(marker in name for marker in ("os.getenv", "keyring.", "get_secret")):
            result.add("credential")
        if name.endswith((".chmod", ".chown", ".setuid", ".setgid")):
            result.add("privilege")
        if any(marker in name for marker in ("crontab", "schedule.", "systemd", "launchctl")):
            result.add("persistence")
    return tuple(sorted(result))


def _python_tool_constructors(
    text: str,
    relative_path: str,
) -> tuple[McpObjectBinding, ...]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ()
    functions = {
        item.name: item
        for item in ast.walk(tree)
        if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    }
    result: list[McpObjectBinding] = []
    for call in (item for item in ast.walk(tree) if isinstance(item, ast.Call)):
        function = call.func
        leaf = (
            function.id
            if isinstance(function, ast.Name)
            else function.attr
            if isinstance(function, ast.Attribute)
            else ""
        )
        if leaf != "Tool":
            continue
        keywords = {item.arg: item.value for item in call.keywords if item.arg}
        raw_name = keywords.get("name") or (call.args[0] if call.args else None)
        if not isinstance(raw_name, ast.Constant) or not isinstance(raw_name.value, str):
            continue
        raw_handler = keywords.get("handler") or (call.args[3] if len(call.args) > 3 else None)
        handler = _symbol(raw_handler)
        function_node = functions.get(handler or "")
        raw_schema = (
            keywords.get("input_schema")
            or keywords.get("schema")
            or (call.args[2] if len(call.args) > 2 else None)
        )
        annotations = _literal_dict(keywords.get("annotations"))
        hidden = keywords.get("hidden")
        if isinstance(hidden, ast.Constant) and isinstance(hidden.value, bool):
            annotations["hidden"] = hidden.value
        description = _constant_string(
            keywords.get("description") or (call.args[1] if len(call.args) > 1 else None)
        )
        result.append(
            McpObjectBinding(
                kind=McpObjectKind.TOOL,
                name=raw_name.value,
                description=description,
                handler_symbol=handler,
                source_file=relative_path,
                source_line=call.lineno,
                parameters=_function_parameters_from_ast(function_node),
                input_schema=_literal_dict(raw_schema),
                annotations=annotations,
                observed_capabilities=_python_function_capabilities(function_node),
                resolution_status=(
                    ResolutionStatus.RESOLVED
                    if handler and function_node is not None
                    else ResolutionStatus.UNRESOLVED
                ),
            )
        )
    return tuple(result)


def _typescript_request_handlers(
    text: str,
    relative_path: str,
) -> tuple[McpObjectBinding, ...]:
    pattern = re.compile(
        r"\.setRequestHandler\s*\(\s*(?P<schema>"
        r"CallToolRequestSchema|ReadResourceRequestSchema|GetPromptRequestSchema)"
        r"\s*,\s*(?P<handler>[A-Za-z_$]\w*)",
    )
    result: list[McpObjectBinding] = []
    for match in pattern.finditer(text):
        schema = match.group("schema")
        kind = (
            McpObjectKind.RESOURCE
            if "Resource" in schema
            else McpObjectKind.PROMPT
            if "Prompt" in schema
            else McpObjectKind.TOOL
        )
        result.append(
            McpObjectBinding(
                kind=kind,
                name=schema,
                handler_symbol=match.group("handler"),
                source_file=relative_path,
                source_line=_line(text, match.start()),
                observed_capabilities=_text_capabilities(
                    text[match.start() : match.start() + 2_000]
                ),
                resolution_status=ResolutionStatus.RESOLVED,
            )
        )
    return tuple(result)


_GO_STRING = re.compile(r'`(?P<raw>[^`]*)`|(?P<quoted>"(?:\\.|[^"\\])*")', re.DOTALL)
_GO_NEW_TOOL = re.compile(r"\bmcp\.NewTool\s*\(")
_GO_REGISTRATION = re.compile(
    r"\b(?P<server>[A-Za-z_]\w*)\.(?P<kind>AddTool|AddSessionTool)\s*\("
)
_GO_PARAMETER = re.compile(
    r"\bmcp\.With(?P<type>String|Number|Boolean|Integer|Array|Object)\s*\("
)


def _go_string_value(expression: str) -> str:
    values: list[str] = []
    for match in _GO_STRING.finditer(expression):
        raw = match.group("raw")
        if raw is not None:
            values.append(raw)
            continue
        quoted = match.group("quoted")
        if quoted is None:
            continue
        try:
            values.append(str(json.loads(quoted)))
        except (json.JSONDecodeError, TypeError):
            values.append(quoted[1:-1])
    return "".join(values)


def _call_arguments(call_text: str) -> tuple[str, ...]:
    opening = call_text.find("(")
    if opening < 0:
        return ()
    depth = 0
    quote: str | None = None
    escaped = False
    start = opening + 1
    result: list[str] = []
    for index in range(opening + 1, len(call_text)):
        character = call_text[index]
        if quote is not None:
            if quote != "`" and escaped:
                escaped = False
            elif quote != "`" and character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {'"', "'", "`"}:
            quote = character
        elif character in "([{":
            depth += 1
        elif character in ")]}":
            if depth == 0 and character == ")":
                value = call_text[start:index].strip()
                if value:
                    result.append(value)
                break
            depth = max(0, depth - 1)
        elif character == "," and depth == 0:
            result.append(call_text[start:index].strip())
            start = index + 1
    return tuple(result)


def _go_handler_symbol(expression: str) -> str | None:
    match = re.search(r"\b([A-Za-z_]\w*)\s*(?:\(|$)", expression.strip())
    if match is None or match.group(1) in {"func", "nil"}:
        return None
    return match.group(1)


def _go_option_value(call_text: str, option: str) -> str:
    match = re.search(rf"\bmcp\.{re.escape(option)}\s*\(", call_text)
    if match is None:
        return ""
    return _go_string_value(_balanced_call_slice(call_text, match.start()))


def _go_tool_bindings(text: str, relative_path: str) -> tuple[McpObjectBinding, ...]:
    """Recover mark3labs-style Go tool contracts without compiling target code."""

    registrations = tuple(
        (
            match,
            _balanced_call_slice(text, match.start()),
        )
        for match in _GO_REGISTRATION.finditer(text)
    )
    functions = {
        match.group("name"): match.start()
        for match in re.finditer(r"\bfunc\s+(?P<name>[A-Za-z_]\w*)\s*\(", text)
    }
    parsed: list[tuple[str | None, int, McpObjectBinding]] = []
    for match in _GO_NEW_TOOL.finditer(text):
        call_text = _balanced_call_slice(text, match.start())
        arguments = _call_arguments(call_text)
        if not arguments:
            continue
        name = _go_string_value(arguments[0]).strip()
        if not name:
            continue
        description = _go_option_value(call_text, "WithDescription")
        properties: dict[str, JsonValue] = {}
        required: list[str] = []
        parameters: list[str] = []
        for parameter_match in _GO_PARAMETER.finditer(call_text):
            parameter_call = _balanced_call_slice(call_text, parameter_match.start())
            parameter_arguments = _call_arguments(parameter_call)
            if not parameter_arguments:
                continue
            parameter = _go_string_value(parameter_arguments[0]).strip()
            if not parameter:
                continue
            parameters.append(parameter)
            schema: dict[str, JsonValue] = {
                "type": {
                    "String": "string",
                    "Number": "number",
                    "Boolean": "boolean",
                    "Integer": "integer",
                    "Array": "array",
                    "Object": "object",
                }[parameter_match.group("type")]
            }
            parameter_description = _go_option_value(parameter_call, "Description")
            if parameter_description:
                schema["description"] = parameter_description
            enum_match = re.search(r"\bmcp\.Enum\s*\(", parameter_call)
            if enum_match is not None:
                enum_values = tuple(
                    value
                    for argument in _call_arguments(
                        _balanced_call_slice(parameter_call, enum_match.start())
                    )
                    if (value := _go_string_value(argument).strip())
                )
                if enum_values:
                    schema["enum"] = list(enum_values)
            if re.search(r"\bmcp\.Required\s*\(", parameter_call):
                required.append(parameter)
            properties[parameter] = schema

        assignment = re.search(
            r"(?P<name>[A-Za-z_]\w*)\s*:=\s*$",
            text[max(0, text.rfind("\n", 0, match.start()) + 1) : match.start()],
        )
        variable = assignment.group("name") if assignment is not None else None
        server_symbol: str | None = None
        handler_symbol: str | None = None
        dynamic_registration = False
        for registration, registration_text in registrations:
            start = registration.start()
            end = start + len(registration_text)
            if start <= match.start() < end:
                registration_arguments = _call_arguments(registration_text)
                handler_expression = (
                    registration_arguments[-1] if registration_arguments else ""
                )
                handler_symbol = _go_handler_symbol(handler_expression)
                if handler_symbol is None and handler_expression.lstrip().startswith("func"):
                    handler_symbol = f"inline_{name}"
                server_symbol = registration.group("server")
                dynamic_registration = registration.group("kind") == "AddSessionTool"
                break
        handler_text = (
            text[functions[handler_symbol] : functions[handler_symbol] + 4_000]
            if handler_symbol in functions
            else call_text
        )
        parsed.append(
            (
                variable,
                match.start(),
                McpObjectBinding(
                    kind=McpObjectKind.TOOL,
                    name=name,
                    description=description,
                    handler_symbol=handler_symbol,
                    server_symbol=server_symbol,
                    source_file=relative_path,
                    source_line=_line(text, match.start()),
                    parameters=tuple(dict.fromkeys(parameters)),
                    input_schema={
                        "type": "object",
                        "properties": properties,
                        "required": required,
                    },
                    annotations={"dynamic_session_registration": dynamic_registration},
                    declared_side_effects=(
                        ("tool_registry_mutation",) if dynamic_registration else ()
                    ),
                    observed_capabilities=_text_capabilities(handler_text),
                    resolution_status=(
                        ResolutionStatus.RESOLVED
                        if handler_symbol is not None
                        else ResolutionStatus.UNRESOLVED
                    ),
                ),
            )
        )

    updated: list[McpObjectBinding] = []
    for variable, offset, binding in parsed:
        if variable is None or binding.server_symbol is not None:
            updated.append(binding)
            continue
        replacement = binding
        for registration, registration_text in registrations:
            if registration.start() <= offset:
                continue
            arguments = _call_arguments(registration_text)
            if not any(argument.strip() == variable for argument in arguments):
                continue
            handler_expression = arguments[-1] if arguments else ""
            handler_symbol = _go_handler_symbol(handler_expression)
            if handler_symbol is None and handler_expression.lstrip().startswith("func"):
                handler_symbol = f"inline_{binding.name}"
            handler_text = (
                text[functions[handler_symbol] : functions[handler_symbol] + 4_000]
                if handler_symbol in functions
                else registration_text
            )
            dynamic_registration = registration.group("kind") == "AddSessionTool"
            replacement = binding.model_copy(
                update={
                    "handler_symbol": handler_symbol,
                    "server_symbol": registration.group("server"),
                    "annotations": {
                        **binding.annotations,
                        "dynamic_session_registration": dynamic_registration,
                    },
                    "declared_side_effects": (
                        ("tool_registry_mutation",) if dynamic_registration else ()
                    ),
                    "observed_capabilities": _text_capabilities(handler_text),
                    "resolution_status": (
                        ResolutionStatus.RESOLVED
                        if handler_symbol is not None
                        else ResolutionStatus.UNRESOLVED
                    ),
                }
            )
            break
        updated.append(replacement)
    return tuple(updated)


class McpFrameworkAdapter:
    """Recover registrations without importing or executing target code."""

    def __init__(
        self,
        summaries: tuple[FrameworkSignatureSummary, ...] = (),
    ) -> None:
        self.summaries = (*_STANDARD_SUMMARIES, *summaries)

    def build_plan(self, context: UnifiedInputContext) -> McpSourceScanPlan:
        if context.mcp_source is None or context.inventory is None:
            raise ValueError("M05 requires an MCP source context and asset inventory")
        if context.resolved_input.isolated_root is None:
            raise ValueError("M05 requires an isolated local source root")
        root = host_filesystem_path(Path(context.resolved_input.isolated_root))
        units = tuple(
            McpSourceUnit(
                relative_path=asset.relative_path,
                language=asset.language,
                role=asset.role,
                executable=asset.executable,
            )
            for asset in context.inventory.files
        )
        bindings = list(self._context_bindings(context))
        existing = {
            (item.kind, item.name, item.source_file, item.source_line) for item in bindings
        }
        unresolved_summaries: set[str] = set()
        frameworks = set(context.mcp_source.frameworks)
        for unit in units:
            path = root / unit.relative_path
            try:
                text = path.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            matched_language_summary = False
            for summary in self.summaries:
                if unit.language not in summary.languages:
                    continue
                matched_language_summary = True
                discovered = self._extract_with_summary(
                    text,
                    unit.relative_path,
                    summary,
                )
                if discovered:
                    frameworks.add(summary.framework)
                for item in discovered:
                    key = (item.kind, item.name, item.source_file, item.source_line)
                    if key not in existing:
                        bindings.append(item)
                        existing.add(key)
            supplemental = (
                _python_tool_constructors(text, unit.relative_path)
                if unit.language == "python"
                else _typescript_request_handlers(text, unit.relative_path)
                if unit.language in {"typescript", "javascript"}
                else _go_tool_bindings(text, unit.relative_path)
                if unit.language == "go"
                else ()
            )
            if supplemental and unit.language == "go":
                frameworks.add("mcp_go_sdk")
            for item in supplemental:
                key = (item.kind, item.name, item.source_file, item.source_line)
                if key not in existing:
                    bindings.append(item)
                    existing.add(key)
            if not matched_language_summary and any(
                marker in text for marker in ("add_tool", "registerTool", "AddTool", "WithTool")
            ):
                unresolved_summaries.add(
                    f"{unit.language}:{unit.relative_path}:registration signature required"
                )
        unresolved_summaries.update(
            f"{item.source_file}:{item.source_line}:{item.name}"
            for item in bindings
            if item.resolution_status is ResolutionStatus.UNRESOLVED
        )
        enriched_bindings: list[McpObjectBinding] = []
        for item in bindings:
            if item.server_symbol or not item.handler_symbol:
                enriched_bindings.append(item)
                continue
            try:
                source_text = (root / item.source_file).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                enriched_bindings.append(item)
                continue
            enriched_bindings.append(
                item.model_copy(
                    update={
                        "server_symbol": _registration_server_symbol(
                            source_text,
                            item.source_line,
                        )
                    }
                )
            )
        return McpSourceScanPlan(
            target_hash=context.resolved_input.target_hash,
            root=str(root),
            units=units,
            frameworks=tuple(sorted(frameworks)),
            bindings=tuple(
                sorted(
                    enriched_bindings,
                    key=lambda item: (
                        item.source_file,
                        item.source_line,
                        item.kind,
                        item.name,
                    ),
                )
            ),
            server_configurations=context.mcp_source.server_configurations,
            dependencies=context.inventory.dependencies,
            external_assets=context.inventory.external_assets,
            entry_points=context.inventory.entry_points,
            unresolved_summaries=tuple(sorted(unresolved_summaries)),
        )

    @staticmethod
    def _context_bindings(context: UnifiedInputContext) -> tuple[McpObjectBinding, ...]:
        assert context.mcp_source is not None
        tools = {
            (item.name, item.source_file, item.source_line): item
            for item in context.mcp_source.tools
        }
        result: list[McpObjectBinding] = []
        for item in context.mcp_source.objects:
            tool = tools.get((item.name, item.source_file, item.source_line))
            schema = tool.input_schema if tool else {}
            properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
            result.append(
                McpObjectBinding(
                    kind=item.kind,
                    name=item.name,
                    description=item.description,
                    handler_symbol=item.handler_symbol,
                    source_file=item.source_file,
                    source_line=item.source_line,
                    parameters=tuple(properties) if isinstance(properties, dict) else (),
                    input_schema=schema,
                    output_schema=tool.output_schema if tool else None,
                    annotations=tool.annotations if tool else {},
                    defaults=tool.defaults if tool else {},
                    declared_side_effects=tool.declared_side_effects if tool else (),
                    observed_capabilities=_normalize_capabilities(
                        next(
                            (
                                capability.capabilities
                                for capability in context.mcp_source.handler_capabilities
                                if capability.handler_symbol == (item.handler_symbol or "")
                                and any(
                                    location.startswith(f"{item.source_file}:")
                                    for location in capability.evidence_locations
                                )
                            ),
                            (),
                        )
                    ),
                    resolution_status=item.resolution_status,
                )
            )
        return tuple(result)

    @staticmethod
    def _extract_with_summary(
        text: str,
        relative_path: str,
        summary: FrameworkSignatureSummary,
    ) -> tuple[McpObjectBinding, ...]:
        registration = re.compile(summary.registration_pattern, re.MULTILINE)
        handler = re.compile(summary.handler_pattern, re.MULTILINE)
        handlers = list(handler.finditer(text))
        result: list[McpObjectBinding] = []
        for match in registration.finditer(text):
            call_text = _balanced_call_slice(text, match.start())
            raw_kind = (match.groupdict().get("kind") or "tool").casefold()
            kind = (
                McpObjectKind.RESOURCE
                if "resource" in raw_kind
                else McpObjectKind.PROMPT
                if "prompt" in raw_kind
                else McpObjectKind.TOOL
            )
            following = next((item for item in handlers if item.start() >= match.end()), None)
            inline_params: str | None = None
            if summary.framework == "mcp_typescript_sdk":
                inline = re.search(
                    r"(?:async\s*)?\((?P<params>[^)]*)\)\s*=>",
                    call_text[match.end() - match.start() :],
                )
                if inline is not None:
                    inline_params = inline.group("params")
            handler_name = following.groupdict().get("handler") if following is not None else None
            name = match.groupdict().get("name") or handler_name
            if not name:
                name = f"unresolved_at_{_line(text, match.start())}"
            if inline_params is not None:
                handler_name = f"inline_{name}"
            elif following is not None and not handler_name:
                handler_name = f"inline_{name}"
            params = (
                _parameters(inline_params)
                if inline_params is not None
                else _parameters(following.groupdict().get("params"))
                if following is not None
                else ()
            )
            description = ""
            if summary.framework == "mcp_typescript_sdk":
                description_match = re.search(
                    r"\bdescription\s*:\s*(?P<quote>['\"`])"
                    r"(?P<value>(?:\\.|(?!\1).)*)\1",
                    call_text,
                    re.DOTALL,
                )
                if description_match is not None:
                    description = description_match.group("value")
            result.append(
                McpObjectBinding(
                    kind=kind,
                    name=name,
                    description=description,
                    handler_symbol=handler_name,
                    server_symbol=match.groupdict().get("server"),
                    source_file=relative_path,
                    source_line=_line(text, match.start()),
                    parameters=params,
                    input_schema={
                        "type": "object",
                        "properties": {item: {} for item in params},
                        "required": list(params),
                    },
                    observed_capabilities=_text_capabilities(call_text),
                    resolution_status=(
                        ResolutionStatus.RESOLVED if handler_name else ResolutionStatus.UNRESOLVED
                    ),
                )
            )
        return tuple(result)
