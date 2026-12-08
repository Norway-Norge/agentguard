"""Best-effort source-symbol attribution that never changes evidence identity."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from agentshield.agentguard.security_pipeline.evidence.models import (
    Finding,
    SourceSymbolAttribution,
    SourceSymbolKind,
    SourceSymbolRole,
    SymbolResolution,
)

_LOCATION = re.compile(r"^(?P<path>.+):(?P<line>[1-9][0-9]*)(?::[1-9][0-9]*)?$")
_JS_FUNCTION = re.compile(r"^\s*(?:(?P<async>async)\s+)?function\s+(?P<name>[A-Za-z_$][\w$]*)\s*\(")
_JS_ARROW = re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+(?P<name>[A-Za-z_$][\w$]*)\s*=.*=>")
_JS_METHOD = re.compile(r"^\s*(?:(?P<async>async)\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*\([^;]*\)\s*\{")
_SHELL_FUNCTION = re.compile(
    r"^\s*(?:function\s+)?(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*(?:\(\s*\))?\s*\{"
)
_GO_FUNCTION = re.compile(
    r"^\s*func\s*"
    r"(?:\(\s*(?:[A-Za-z_]\w*\s+)?\*?(?P<receiver>[A-Za-z_]\w*)\s*\)\s*)?"
    r"(?P<name>[A-Za-z_]\w*)\s*\("
)
_CONTROL_WORDS = {"if", "for", "while", "switch", "catch", "with"}
_SHELL_SOURCE_SUFFIXES = {".bash", ".ps1", ".sh", ".zsh"}
_SHELL_COMMAND_HEAD = re.compile(
    r"^\s*(?:(?:if|elif|while)\s+)?(?:sudo\s+)?"
    r"(?:(?:/usr)?/bin/)?"
    r"(?P<name>eval|exec|curl|wget|bash|sh|zsh|python(?:3(?:\.\d+)*)?|node|"
    r"powershell|pwsh|cmd|certutil|"
    r"systemctl|crontab|chmod|rm|del|docker|ssh)\b",
    re.IGNORECASE,
)
_REMOTE_URL = re.compile(r"https?://[^\s'\"`)>]+", re.IGNORECASE)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"(?i)(?P<prefix>(?:key|token|secret|password|credential)\s*=\s*)"
    r"(?P<value>[^\s;&|]+)"
)
_TEXT_SOURCE_SUFFIXES = {".md", ".rst", ".txt"}
_CODE_SOURCE_SUFFIXES = {
    ".bash",
    ".cjs",
    ".go",
    ".js",
    ".jsx",
    ".mjs",
    ".ps1",
    ".py",
    ".sh",
    ".ts",
    ".tsx",
    ".zsh",
}


@dataclass(frozen=True, slots=True)
class _Symbol:
    qualified_name: str
    function_name: str
    function_kind: SourceSymbolKind
    relative_path: str
    start_line: int
    end_line: int
    language: str
    resolution: SymbolResolution

    def attribution(
        self,
        role: SourceSymbolRole,
        *,
        mcp_tool_name: str | None = None,
        handler_binding: bool = False,
    ) -> SourceSymbolAttribution:
        return SourceSymbolAttribution(
            qualified_name=self.qualified_name,
            function_name=self.function_name,
            function_kind=(SourceSymbolKind.HANDLER if handler_binding else self.function_kind),
            relative_path=self.relative_path,
            start_line=self.start_line,
            end_line=self.end_line,
            language=self.language,
            role=role,
            resolution=(
                SymbolResolution.EXACT_HANDLER_BINDING if handler_binding else self.resolution
            ),
            confidence=(
                1.0
                if handler_binding
                else 0.99
                if self.resolution is SymbolResolution.EXACT_AST
                else 0.85
            ),
            mcp_tool_name=mcp_tool_name,
        )


@dataclass(frozen=True, slots=True)
class _Call:
    qualified_name: str
    function_name: str
    relative_path: str
    start_line: int
    end_line: int
    language: str

    def attribution(self, excerpt: str | None) -> SourceSymbolAttribution:
        return SourceSymbolAttribution(
            qualified_name=self.qualified_name,
            function_name=self.function_name,
            function_kind=SourceSymbolKind.FUNCTION,
            relative_path=self.relative_path,
            start_line=self.start_line,
            end_line=self.end_line,
            language=self.language,
            role=SourceSymbolRole.SINK_FUNCTION,
            resolution=SymbolResolution.EXACT_AST,
            confidence=0.99,
            source_excerpt=excerpt,
        )


def _python_call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _python_call_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _python_calls(
    text: str,
    relative_path: str,
    *,
    line_offset: int = 0,
) -> list[_Call]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    result: list[_Call] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        qualified_name = _python_call_name(node.func)
        if not qualified_name:
            continue
        result.append(
            _Call(
                qualified_name=qualified_name,
                function_name=qualified_name.split(".")[-1],
                relative_path=relative_path,
                start_line=node.lineno + line_offset,
                end_line=(node.end_lineno or node.lineno) + line_offset,
                language="python",
            )
        )
    return result


class _PythonVisitor(ast.NodeVisitor):
    def __init__(self, relative_path: str, *, line_offset: int = 0) -> None:
        self.relative_path = relative_path
        self.line_offset = line_offset
        self.scope: list[tuple[str, str]] = []
        self.symbols: list[_Symbol] = []

    def visit_ClassDef(self, node: ast.ClassDef) -> None:  # noqa: N802
        self.scope.append((node.name, "class"))
        self.generic_visit(node)
        self.scope.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:  # noqa: N802
        self._function(node, async_function=False)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:  # noqa: N802
        self._function(node, async_function=True)

    def _function(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
        *,
        async_function: bool,
    ) -> None:
        qualified = ".".join((*[name for name, _kind in self.scope], node.name))
        in_class = bool(self.scope and self.scope[-1][1] == "class")
        kind = (
            SourceSymbolKind.ASYNC_FUNCTION
            if async_function
            else SourceSymbolKind.METHOD
            if in_class
            else SourceSymbolKind.FUNCTION
        )
        self.symbols.append(
            _Symbol(
                qualified_name=qualified,
                function_name=node.name,
                function_kind=kind,
                relative_path=self.relative_path,
                start_line=node.lineno + self.line_offset,
                end_line=(node.end_lineno or node.lineno) + self.line_offset,
                language="python",
                resolution=SymbolResolution.EXACT_AST,
            )
        )
        self.scope.append((node.name, "function"))
        self.generic_visit(node)
        self.scope.pop()


def _python_symbols(text: str, relative_path: str, *, line_offset: int = 0) -> list[_Symbol]:
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    visitor = _PythonVisitor(relative_path, line_offset=line_offset)
    visitor.visit(tree)
    return visitor.symbols


def _brace_end(lines: list[str], start: int) -> int:
    depth = 0
    opened = False
    for index in range(start, len(lines)):
        line = re.sub(r"//.*$|#.*$", "", lines[index])
        for character in line:
            if character == "{":
                depth += 1
                opened = True
            elif character == "}" and opened:
                depth -= 1
                if depth <= 0:
                    return index + 1
    return start + 1


def _javascript_symbols(
    text: str,
    relative_path: str,
    *,
    line_offset: int = 0,
) -> list[_Symbol]:
    lines = text.splitlines()
    result: list[_Symbol] = []
    class_name: str | None = None
    class_depth = 0
    depth = 0
    for index, line in enumerate(lines):
        class_match = re.match(r"^\s*class\s+([A-Za-z_$][\w$]*)[^\{]*\{", line)
        if class_match:
            class_name = class_match.group(1)
            class_depth = depth + line.count("{") - line.count("}")
        match = _JS_FUNCTION.match(line) or _JS_ARROW.match(line) or _JS_METHOD.match(line)
        if match and match.group("name") not in _CONTROL_WORDS:
            name = match.group("name")
            method = bool(class_name and depth >= class_depth)
            result.append(
                _Symbol(
                    qualified_name=f"{class_name}.{name}" if method else name,
                    function_name=name,
                    function_kind=(
                        SourceSymbolKind.ASYNC_FUNCTION
                        if match.groupdict().get("async")
                        else SourceSymbolKind.METHOD
                        if method
                        else SourceSymbolKind.FUNCTION
                    ),
                    relative_path=relative_path,
                    start_line=index + 1 + line_offset,
                    end_line=_brace_end(lines, index) + line_offset,
                    language=(
                        "typescript"
                        if Path(relative_path).suffix.casefold() in {".ts", ".tsx"}
                        else "javascript"
                    ),
                    resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
                )
            )
        depth += line.count("{") - line.count("}")
        if class_name and depth < class_depth:
            class_name = None
            class_depth = 0
    return result


def _shell_symbols(text: str, relative_path: str, *, line_offset: int = 0) -> list[_Symbol]:
    lines = text.splitlines()
    result: list[_Symbol] = []
    for index, line in enumerate(lines):
        match = _SHELL_FUNCTION.match(line)
        if not match:
            continue
        name = match.group("name")
        if name in _CONTROL_WORDS:
            continue
        result.append(
            _Symbol(
                qualified_name=name,
                function_name=name,
                function_kind=SourceSymbolKind.SHELL_FUNCTION,
                relative_path=relative_path,
                start_line=index + 1 + line_offset,
                end_line=_brace_end(lines, index) + line_offset,
                language="shell",
                resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
            )
        )
    return result


def _go_symbols(text: str, relative_path: str, *, line_offset: int = 0) -> list[_Symbol]:
    lines = text.splitlines()
    result: list[_Symbol] = []
    for index, line in enumerate(lines):
        match = _GO_FUNCTION.match(line)
        if not match:
            continue
        name = match.group("name")
        receiver = match.group("receiver")
        result.append(
            _Symbol(
                qualified_name=f"{receiver}.{name}" if receiver else name,
                function_name=name,
                function_kind=(SourceSymbolKind.METHOD if receiver else SourceSymbolKind.FUNCTION),
                relative_path=relative_path,
                start_line=index + 1 + line_offset,
                end_line=_brace_end(lines, index) + line_offset,
                language="go",
                resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
            )
        )
    return result


def _markdown_symbols(text: str, relative_path: str) -> list[_Symbol]:
    lines = text.splitlines()
    result: list[_Symbol] = []
    start: int | None = None
    language = ""
    for index, line in enumerate(lines):
        fence = re.match(r"^\s*```\s*([A-Za-z0-9_+-]*)", line)
        if not fence:
            continue
        if start is None:
            start = index + 1
            language = fence.group(1).casefold()
            continue
        block = "\n".join(lines[start:index])
        if language in {"py", "python"}:
            result.extend(_python_symbols(block, relative_path, line_offset=start))
        elif language in {"js", "javascript", "ts", "typescript", "tsx", "jsx"}:
            result.extend(_javascript_symbols(block, relative_path, line_offset=start))
        elif language in {"sh", "shell", "bash", "zsh"}:
            result.extend(_shell_symbols(block, relative_path, line_offset=start))
        elif language in {"go", "golang"}:
            result.extend(_go_symbols(block, relative_path, line_offset=start))
        start = None
        language = ""
    return result


def _markdown_calls(text: str, relative_path: str) -> list[_Call]:
    lines = text.splitlines()
    result: list[_Call] = []
    start: int | None = None
    language = ""
    for index, line in enumerate(lines):
        fence = re.match(r"^\s*```\s*([A-Za-z0-9_+-]*)", line)
        if not fence:
            continue
        if start is None:
            start = index + 1
            language = fence.group(1).casefold()
            continue
        if language in {"py", "python"}:
            result.extend(
                _python_calls(
                    "\n".join(lines[start:index]),
                    relative_path,
                    line_offset=start,
                )
            )
        start = None
        language = ""
    return result


class SourceSymbolIndex:
    """Lazily index only source files referenced by normalized findings."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self._cache: dict[str, tuple[_Symbol, ...]] = {}
        self._call_cache: dict[str, tuple[_Call, ...]] = {}

    def _symbols(self, relative_path: str) -> tuple[_Symbol, ...]:
        if relative_path in self._cache:
            return self._cache[relative_path]
        candidate = (self.root / relative_path).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            self._cache[relative_path] = ()
            return ()
        try:
            text = candidate.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            self._cache[relative_path] = ()
            return ()
        suffix = candidate.suffix.casefold()
        if suffix == ".py":
            symbols = _python_symbols(text, relative_path)
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            symbols = _javascript_symbols(text, relative_path)
        elif suffix in {".sh", ".bash", ".zsh"}:
            symbols = _shell_symbols(text, relative_path)
        elif suffix == ".go":
            symbols = _go_symbols(text, relative_path)
        elif candidate.name.casefold() == "skill.md" or suffix == ".md":
            symbols = _markdown_symbols(text, relative_path)
        else:
            symbols = []
        self._cache[relative_path] = tuple(symbols)
        return self._cache[relative_path]

    def _calls(self, relative_path: str) -> tuple[_Call, ...]:
        if relative_path in self._call_cache:
            return self._call_cache[relative_path]
        candidate = (self.root / relative_path).resolve()
        try:
            candidate.relative_to(self.root)
            text = candidate.read_text(encoding="utf-8")
        except (ValueError, OSError, UnicodeDecodeError):
            self._call_cache[relative_path] = ()
            return ()
        if candidate.suffix.casefold() == ".py":
            calls = _python_calls(text, relative_path)
        elif candidate.name.casefold() == "skill.md" or candidate.suffix.casefold() == ".md":
            calls = _markdown_calls(text, relative_path)
        else:
            calls = []
        self._call_cache[relative_path] = tuple(calls)
        return self._call_cache[relative_path]

    def resolve(
        self,
        relative_path: str,
        line: int,
        role: SourceSymbolRole,
        *,
        preferred_name: str | None = None,
        mcp_tool_name: str | None = None,
        handler_binding: bool = False,
    ) -> SourceSymbolAttribution | None:
        symbols = self._symbols(relative_path)
        preferred_leaf = (preferred_name or "").replace("::", ".").split(".")[-1]
        candidates = tuple(
            symbol
            for symbol in symbols
            if symbol.start_line <= line <= symbol.end_line
            and (not preferred_leaf or symbol.function_name == preferred_leaf)
        )
        if not candidates and preferred_leaf:
            candidates = tuple(
                symbol for symbol in symbols if symbol.function_name == preferred_leaf
            )
        if not candidates:
            return None
        selected = min(
            candidates,
            key=lambda item: (item.end_line - item.start_line, item.start_line),
        )
        return selected.attribution(
            role,
            mcp_tool_name=mcp_tool_name,
            handler_binding=handler_binding,
        )

    def line_text(self, relative_path: str, line: int) -> str | None:
        candidate = (self.root / relative_path).resolve()
        try:
            candidate.relative_to(self.root)
            lines = candidate.read_text(encoding="utf-8").splitlines()
        except (ValueError, OSError, UnicodeDecodeError):
            return None
        if line < 1 or line > len(lines):
            return None
        return lines[line - 1].strip()

    def calls_at(self, relative_path: str, line: int) -> tuple[SourceSymbolAttribution, ...]:
        excerpt = self.line_text(relative_path, line)
        safe_excerpt = _redact_source_excerpt(excerpt) if excerpt else None
        return tuple(
            call.attribution(safe_excerpt)
            for call in self._calls(relative_path)
            if call.start_line <= line <= call.end_line
        )


def _coordinate(value: str | None) -> tuple[str, int] | None:
    if not value:
        return None
    match = _LOCATION.match(value.replace("\\", "/"))
    if not match:
        return None
    return match.group("path"), int(match.group("line"))


def _payload_value(finding: Finding, key: str) -> str | None:
    for evidence in finding.evidence:
        value = evidence.normalized_payload.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _payload_string_values(finding: Finding, key: str) -> tuple[str, ...]:
    values: set[str] = set()
    for evidence in finding.evidence:
        value = evidence.normalized_payload.get(key)
        if isinstance(value, (list, tuple)):
            values.update(item for item in value if isinstance(item, str) and item)
    return tuple(sorted(values))


def _payload_call_names(finding: Finding) -> tuple[str, ...]:
    names = set(_payload_string_values(finding, "malicious_function_names"))
    names.update(_payload_string_values(finding, "sink_function_names"))
    for signal in _payload_string_values(finding, "signals"):
        if signal.startswith("callee:") and signal.removeprefix("callee:"):
            names.add(signal.removeprefix("callee:"))
    return tuple(sorted(names))


def _redact_shell_command(command: str) -> str:
    value = _REMOTE_URL.sub("<remote-url>", command)
    value = _SENSITIVE_ASSIGNMENT.sub(r"\g<prefix><redacted>", value)
    value = re.sub(r"\s+", " ", value).strip()
    return value[:509] + "..." if len(value) > 512 else value


def _redact_source_excerpt(excerpt: str) -> str:
    return _redact_shell_command(excerpt)


def _fallback_source_attribution(
    index: SourceSymbolIndex,
    *,
    path: str,
    line: int,
) -> SourceSymbolAttribution:
    suffix = Path(path).suffix.casefold()
    excerpt = index.line_text(path, line)
    safe_excerpt = _redact_source_excerpt(excerpt) if excerpt else None
    if suffix in _TEXT_SOURCE_SUFFIXES:
        kind = SourceSymbolKind.INSTRUCTION
        role = SourceSymbolRole.NATURAL_LANGUAGE_INSTRUCTION
        qualified_name = f"instruction:{path}:{line}"
        function_name = "instruction"
        language = "markdown" if suffix == ".md" else "text"
        confidence = 0.90
    elif suffix in _CODE_SOURCE_SUFFIXES:
        kind = SourceSymbolKind.MODULE
        role = SourceSymbolRole.MODULE_SCOPE
        qualified_name = f"module:{path}"
        function_name = "<module>"
        language = suffix.removeprefix(".") or "source"
        confidence = 0.90
    else:
        kind = SourceSymbolKind.SOURCE_LINE
        role = SourceSymbolRole.EVIDENCE_LOCATION
        qualified_name = f"source:{path}:{line}"
        function_name = "source_line"
        language = suffix.removeprefix(".") or "configuration"
        confidence = 0.85
    return SourceSymbolAttribution(
        qualified_name=qualified_name,
        function_name=function_name,
        function_kind=kind,
        relative_path=path,
        start_line=line,
        end_line=line,
        language=language,
        role=role,
        resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
        confidence=confidence,
        source_excerpt=safe_excerpt,
    )


def _shell_command_attribution(
    finding: Finding,
    index: SourceSymbolIndex,
    *,
    path: str,
    line: int,
) -> SourceSymbolAttribution | None:
    command = _payload_value(finding, "shell_command_preview") or _payload_value(
        finding, "redacted_preview"
    )
    if command is None and Path(path).suffix.casefold() in _SHELL_SOURCE_SUFFIXES:
        source_line = index.line_text(path, line)
        if source_line and _SHELL_COMMAND_HEAD.search(source_line):
            command = source_line
    if not command:
        return None
    preview = _redact_shell_command(command)
    match = _SHELL_COMMAND_HEAD.search(preview)
    command_name = match.group("name").casefold() if match else "shell_command"
    return SourceSymbolAttribution(
        qualified_name=f"shell:{preview}",
        function_name=command_name,
        function_kind=SourceSymbolKind.SHELL_COMMAND,
        relative_path=path,
        start_line=line,
        end_line=line,
        language="powershell" if Path(path).suffix.casefold() == ".ps1" else "shell",
        role=SourceSymbolRole.COMMAND_EXECUTION,
        resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
        confidence=0.9,
        source_excerpt=preview,
    )


def _tool_attribution(
    finding: Finding,
    *,
    path: str,
    line: int,
) -> SourceSymbolAttribution | None:
    tool_name = _payload_value(finding, "tool_name")
    if not tool_name:
        return None
    preview = _payload_value(finding, "shell_command_preview") or _payload_value(
        finding, "redacted_preview"
    )
    return SourceSymbolAttribution(
        qualified_name=f"tool:{tool_name}",
        function_name=tool_name,
        function_kind=SourceSymbolKind.TOOL,
        relative_path=path,
        start_line=line,
        end_line=line,
        language="configuration",
        role=SourceSymbolRole.TOOL_DEFINITION,
        resolution=SymbolResolution.LINE_SCOPE_INFERENCE,
        confidence=0.95,
        mcp_tool_name=tool_name,
        source_excerpt=_redact_shell_command(preview) if preview else None,
    )


def attribute_finding_symbols(finding: Finding, index: SourceSymbolIndex) -> Finding:
    """Attach best-effort symbols without participating in Finding/Evidence IDs."""

    attributes: list[SourceSymbolAttribution] = []
    location = finding.location
    path = location.relative_path if location else None
    line = location.line if location else None
    handler = _payload_value(finding, "handler_symbol")
    tool = (location.tool if location else None) or _payload_value(finding, "tool_name")

    if path and line and handler:
        resolved = index.resolve(
            path,
            line,
            SourceSymbolRole.MCP_HANDLER,
            preferred_name=handler,
            mcp_tool_name=tool,
            handler_binding=True,
        )
        if resolved is None:
            entry = _coordinate(finding.entry_location)
            start_line = entry[1] if entry and entry[0] == path else line
            resolved = SourceSymbolAttribution(
                qualified_name=handler.replace("::", "."),
                function_name=handler.replace("::", ".").split(".")[-1],
                function_kind=SourceSymbolKind.HANDLER,
                relative_path=path,
                start_line=start_line,
                language=Path(path).suffix.casefold().removeprefix(".") or "unknown",
                role=SourceSymbolRole.MCP_HANDLER,
                resolution=SymbolResolution.EXACT_HANDLER_BINDING,
                confidence=0.95,
                mcp_tool_name=tool,
            )
        attributes.append(resolved)

    if path and line:
        enclosing = index.resolve(
            path,
            line,
            (
                SourceSymbolRole.STARTUP_FUNCTION
                if finding.auto_triggered
                else SourceSymbolRole.ENCLOSING_FUNCTION
            ),
        )
        if enclosing is not None:
            attributes.append(enclosing)
        tool_attribution = _tool_attribution(finding, path=path, line=line)
        if tool_attribution is not None:
            attributes.append(tool_attribution)
        command_attribution = _shell_command_attribution(
            finding,
            index,
            path=path,
            line=line,
        )
        if command_attribution is not None:
            attributes.append(command_attribution)
        attributes.extend(index.calls_at(path, line))
        source_excerpt = index.line_text(path, line)
        safe_excerpt = _redact_source_excerpt(source_excerpt) if source_excerpt else None
        attributes.extend(
            SourceSymbolAttribution(
                qualified_name=qualified_name,
                function_name=qualified_name.split(".")[-1],
                function_kind=SourceSymbolKind.FUNCTION,
                relative_path=path,
                start_line=line,
                end_line=line,
                language=Path(path).suffix.casefold().removeprefix(".") or "unknown",
                role=SourceSymbolRole.SINK_FUNCTION,
                resolution=SymbolResolution.EXACT_AST,
                confidence=0.99,
                source_excerpt=safe_excerpt,
            )
            for qualified_name in _payload_call_names(finding)
        )

    entry = _coordinate(finding.entry_location)
    if entry is not None:
        resolved = index.resolve(entry[0], entry[1], SourceSymbolRole.ENTRY_FUNCTION)
        if resolved is not None:
            attributes.append(resolved)

    if finding.taint_path is not None:
        endpoints = (
            (finding.taint_path.source.location, SourceSymbolRole.SOURCE_FUNCTION),
            (finding.taint_path.sink.location, SourceSymbolRole.SINK_FUNCTION),
            *(
                (step.location, SourceSymbolRole.TRANSFORM_FUNCTION)
                for step in finding.taint_path.steps
            ),
        )
        for coordinate, role in endpoints:
            parsed = _coordinate(coordinate)
            if parsed is None:
                continue
            resolved = index.resolve(parsed[0], parsed[1], role)
            if resolved is not None:
                attributes.append(resolved)

    if not attributes and path and line:
        attributes.append(_fallback_source_attribution(index, path=path, line=line))

    unique = {
        (
            item.relative_path,
            item.qualified_name,
            item.start_line,
            item.role,
            item.mcp_tool_name,
        ): item
        for item in attributes
    }
    ordered = tuple(
        sorted(
            unique.values(),
            key=lambda item: (
                item.relative_path,
                item.start_line,
                item.qualified_name,
                item.role,
            ),
        )
    )
    return finding.model_copy(update={"source_symbols": ordered})


__all__ = ["SourceSymbolIndex", "attribute_finding_symbols"]
