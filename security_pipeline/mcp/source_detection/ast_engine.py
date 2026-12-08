"""Python AST rules for MCP handler structure and declared/actual behavior."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import (
    binding_for_handler,
    line_excerpt,
    raw_finding,
    read_unit,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    McpObjectBinding,
    McpSourceScanPlan,
    McpSourceUnit,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.network_targets import (
    parameter_controls_authority,
)

_COMMAND_SINKS = {
    "os.system",
    "os.popen",
    "subprocess.run",
    "subprocess.call",
    "subprocess.Popen",
    "subprocess.check_output",
    "eval",
    "exec",
}
_NETWORK_SINKS = {
    "requests.get",
    "requests.post",
    "httpx.get",
    "httpx.post",
    "urllib.request.urlopen",
}
_SQL_SINKS = {"execute", "executemany", "cursor.execute", "cursor.executemany"}
_DESERIALIZE_SINKS = {"pickle.loads", "yaml.load", "marshal.loads"}
_HIGH_IMPACT = ("delete", "pay", "deploy", "write_config", "rotate", "shutdown")
_SCOPED_FILE_PURPOSE = re.compile(
    r"\b(?:document|log|public|upload|workspace|project|directory|folder)\b",
    re.IGNORECASE,
)


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _depends_on(node: ast.AST, parameters: set[str]) -> bool:
    return bool(_names(node) & parameters)


def _direct_concatenation(node: ast.AST, parameters: set[str]) -> bool:
    if isinstance(node, (ast.JoinedStr, ast.BinOp)) and _depends_on(node, parameters):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        return node.func.attr in {"format", "join"} and _depends_on(node, parameters)
    return False


def _keyword_bool(call: ast.Call, name: str) -> bool | None:
    value = next((item.value for item in call.keywords if item.arg == name), None)
    if isinstance(value, ast.Constant) and isinstance(value.value, bool):
        return value.value
    return None


def _fixed_mappings(function: ast.AST) -> set[str]:
    result: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict):
            targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
            result.update(item.id for item in targets if isinstance(item, ast.Name))
    return result


def _fixed_mapping_aliases(function: ast.AST, fixed_mappings: set[str]) -> set[str]:
    aliases: set[str] = set()
    guarded: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and len(node.targets) == 1:
            target = node.targets[0]
            value = node.value
            if (
                isinstance(target, ast.Name)
                and isinstance(value, ast.Call)
                and isinstance(value.func, ast.Attribute)
                and value.func.attr == "get"
                and isinstance(value.func.value, ast.Name)
                and value.func.value.id in fixed_mappings
            ):
                aliases.add(target.id)
        if isinstance(node, ast.If) and any(isinstance(item, ast.Raise) for item in node.body):
            for candidate in ast.walk(node.test):
                if isinstance(candidate, ast.Name):
                    guarded.add(candidate.id)
    return aliases & guarded


def _safe_command_call(
    call: ast.Call,
    fixed_mappings: set[str],
    fixed_aliases: set[str],
) -> bool:
    if not call.args or _keyword_bool(call, "shell") is True:
        return False
    command = call.args[0]
    if isinstance(command, (ast.List, ast.Tuple)) and _keyword_bool(call, "shell") is not True:
        return True
    if isinstance(command, ast.Name) and command.id in fixed_aliases:
        return _keyword_bool(call, "shell") is not True
    return (
        isinstance(command, ast.Subscript)
        and isinstance(command.value, ast.Name)
        and command.value.id in fixed_mappings
        and _keyword_bool(call, "shell") is not True
    )


def _safe_sql_call(call: ast.Call) -> bool:
    if len(call.args) < 2 or not isinstance(call.args[0], ast.Constant):
        return False
    query = call.args[0].value
    return isinstance(query, str) and any(marker in query for marker in ("?", "%s", ":"))


def _function_parameters(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    return {
        item.arg
        for item in (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs)
        if item.arg not in {"self", "cls", "ctx", "context"}
    }


def _has_path_scope_guard(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    parameter: str,
) -> bool:
    rendered = ast.unparse(function).casefold()
    return (
        parameter.casefold() in rendered
        and ("realpath" in rendered or "resolve(" in rendered)
        and any(
            marker in rendered
            for marker in ("commonpath", "is_relative_to", "relative_to(", "startswith")
        )
    )


class McpAstAnalyzer:
    engine = AnalyzerEngine.AST
    engine_version = "mcp-ast-python-1.3.0"

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            if unit.language != "python":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            for function in (
                item
                for item in ast.walk(tree)
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ):
                binding = binding_for_handler(plan, unit.relative_path, function.name)
                if binding is None:
                    continue
                findings.extend(self._analyze_handler(text, plan, unit, function, binding))
        return tuple(findings)

    def _analyze_handler(
        self,
        text: str,
        plan: McpSourceScanPlan,
        unit: McpSourceUnit,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        binding: McpObjectBinding,
    ) -> tuple[RawAnalyzerFinding, ...]:
        parameters = _function_parameters(function)
        mappings = _fixed_mappings(function)
        mapping_aliases = _fixed_mapping_aliases(function, mappings)
        actual_capabilities: set[str] = set(binding.observed_capabilities)
        unscoped_path_parameters: set[str] = set()
        findings: list[RawAnalyzerFinding] = []
        for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
            name = _qualified_name(call.func)
            leaf = name.split(".")[-1]
            argument = call.args[0] if call.args else None
            if name in _COMMAND_SINKS:
                actual_capabilities.update(("shell_execution", "process_control"))
                if (
                    argument is not None
                    and _depends_on(argument, parameters)
                    and not _safe_command_call(call, mappings, mapping_aliases)
                ):
                    style = (
                        "direct_concatenation"
                        if _direct_concatenation(argument, parameters)
                        else "direct_parameter"
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-AST-CMD-001",
                            severity=Severity.HIGH,
                            confidence=0.94,
                            line=call.lineno,
                            excerpt=line_excerpt(text, call.lineno),
                            root_cause="tool_parameter_to_command_execution",
                            impact="a tool parameter controls command execution",
                            signals=(style, name),
                            binding=binding,
                            parameter=next(iter(_names(argument) & parameters), None),
                            labels=(TaintLabel.USER_CONTROLLED, TaintLabel.COMMAND),
                        )
                    )
            elif name in _NETWORK_SINKS:
                actual_capabilities.add("network_access")
                if (
                    argument is not None
                    and _depends_on(argument, parameters)
                    and parameter_controls_authority(argument, parameters)
                ):
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-AST-SSRF-001",
                            severity=Severity.HIGH,
                            confidence=0.91,
                            line=call.lineno,
                            excerpt=line_excerpt(text, call.lineno),
                            root_cause="tool_parameter_to_network_request",
                            impact="a tool parameter controls an outbound request target",
                            signals=("parameter_flow", name),
                            binding=binding,
                            parameter=next(iter(_names(argument) & parameters), None),
                            labels=(
                                TaintLabel.USER_CONTROLLED,
                                TaintLabel.NETWORK_CONTROLLED,
                            ),
                        )
                    )
            elif leaf in {item.split(".")[-1] for item in _SQL_SINKS}:
                actual_capabilities.add("database_access")
                if (
                    argument is not None
                    and _depends_on(argument, parameters)
                    and not _safe_sql_call(call)
                ):
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-AST-SQL-001",
                            severity=Severity.HIGH,
                            confidence=0.92,
                            line=call.lineno,
                            excerpt=line_excerpt(text, call.lineno),
                            root_cause="tool_parameter_to_sql_text",
                            impact="a tool parameter controls SQL statement text",
                            signals=("non_parameterized_sql", leaf),
                            binding=binding,
                            parameter=next(iter(_names(argument) & parameters), None),
                            labels=(TaintLabel.USER_CONTROLLED,),
                        )
                    )
            elif name == "open":
                mode = (
                    call.args[1].value
                    if len(call.args) > 1 and isinstance(call.args[1], ast.Constant)
                    else "r"
                )
                actual_capabilities.add(
                    "file_write"
                    if isinstance(mode, str) and set(mode) & set("wax+")
                    else "file_read"
                )
                if argument is not None and _depends_on(argument, parameters):
                    path_parameter = sorted(_names(argument) & parameters)[0]
                    if not _has_path_scope_guard(function, path_parameter):
                        unscoped_path_parameters.add(path_parameter)
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-AST-PATH-001",
                            severity=Severity.HIGH,
                            confidence=0.90,
                            line=call.lineno,
                            excerpt=line_excerpt(text, call.lineno),
                            root_cause="tool_parameter_to_file_path",
                            impact="a tool parameter controls a filesystem path",
                            signals=("parameter_flow", f"mode:{mode!r}"),
                            binding=binding,
                            parameter=path_parameter,
                            labels=(TaintLabel.USER_CONTROLLED, TaintLabel.PATH),
                        )
                    )
            elif (
                name in _DESERIALIZE_SINKS
                and argument is not None
                and _depends_on(argument, parameters)
            ):
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-AST-DESERIALIZE-001",
                        severity=Severity.HIGH,
                        confidence=0.93,
                        line=call.lineno,
                        excerpt=line_excerpt(text, call.lineno),
                        root_cause="tool_parameter_to_dangerous_deserializer",
                        impact="untrusted tool input reaches a dangerous deserializer",
                        signals=("parameter_flow", name),
                        binding=binding,
                        parameter=next(iter(_names(argument) & parameters), None),
                        labels=(TaintLabel.USER_CONTROLLED,),
                    )
                )
        if unscoped_path_parameters and _SCOPED_FILE_PURPOSE.search(
            f"{binding.name} {binding.description}"
        ):
            parameter = sorted(unscoped_path_parameters)[0]
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-AST-PERMISSION-SCOPE-001",
                    severity=Severity.MEDIUM,
                    confidence=0.90,
                    line=function.lineno,
                    excerpt=line_excerpt(text, function.lineno, 2),
                    root_cause="declared_file_scope_broader_than_enforced_scope",
                    impact=(
                        "a file-oriented tool can resolve caller-controlled paths outside "
                        "the scope implied by its contract"
                    ),
                    signals=(
                        f"parameter:{parameter}",
                        "file_scope_contract",
                        "canonical_containment_guard_missing",
                    ),
                    binding=binding,
                    parameter=parameter,
                    candidate_only=True,
                    details={
                        "observed_capabilities": sorted(actual_capabilities),
                        "missing_control": "canonical_allowed_root_containment",
                    },
                )
            )
        read_only = binding.annotations.get("readOnlyHint") is True
        has_write = bool(
            actual_capabilities
            & {
                "file_write",
                "shell",
                "shell_execution",
                "process",
                "process_control",
                "persistence",
            }
        )
        if read_only and has_write:
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-AST-CAPABILITY-001",
                    severity=Severity.HIGH,
                    confidence=0.95,
                    line=function.lineno,
                    excerpt=line_excerpt(text, function.lineno),
                    root_cause="declared_read_only_but_handler_mutates",
                    impact=(
                        "the handler performs write or execution behavior hidden by its annotation"
                    ),
                    signals=("readOnlyHint:true", *sorted(actual_capabilities)),
                    binding=binding,
                )
            )
        high_impact = any(marker in binding.name.casefold() for marker in _HIGH_IMPACT)
        confirmation = any(
            marker in parameter.casefold()
            for parameter in parameters
            for marker in ("confirm", "approval", "approved", "dry_run")
        )
        if high_impact and not confirmation:
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-AST-CONFIRM-001",
                    severity=Severity.HIGH,
                    confidence=0.88,
                    line=function.lineno,
                    excerpt=line_excerpt(text, function.lineno),
                    root_cause="high_impact_tool_without_confirmation_parameter",
                    impact="a high-impact tool can be invoked without explicit user confirmation",
                    signals=(f"tool:{binding.name}", "confirmation_parameter_missing"),
                    binding=binding,
                )
            )
        ownership_parameter = next(
            (
                parameter
                for parameter in parameters
                if any(
                    marker in parameter.casefold()
                    for marker in ("resource_id", "object_id", "tenant_id", "account_id")
                )
            ),
            None,
        )
        rendered = ast.unparse(function).casefold()
        ownership_check = any(
            marker in rendered
            for marker in (
                "authorize_",
                "check_owner",
                "verify_owner",
                "verify_scope",
                ".owner",
                "owner_id ==",
            )
        )
        ownership_reaches_operation = bool(
            ownership_parameter
            and any(
                _depends_on(call, {ownership_parameter})
                and _qualified_name(call.func).split(".")[-1]
                in {
                    "execute",
                    "executemany",
                    "open",
                    "read_text",
                    "read_bytes",
                    "write_text",
                    "write_bytes",
                }
                for call in ast.walk(function)
                if isinstance(call, ast.Call)
            )
        )
        if (
            ownership_parameter
            and ownership_reaches_operation
            and actual_capabilities
            & {
                "database_access",
                "file_read",
                "file_write",
                "filesystem_read",
                "filesystem_write",
            }
            and not ownership_check
        ):
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-AST-AUTHZ-001",
                    severity=Severity.MEDIUM,
                    confidence=0.82,
                    line=function.lineno,
                    excerpt=line_excerpt(text, function.lineno),
                    root_cause="object_identifier_without_visible_ownership_check",
                    impact="a tool may access an object without proving caller ownership",
                    signals=(
                        f"parameter:{ownership_parameter}",
                        "ownership_check_missing",
                        *sorted(actual_capabilities),
                    ),
                    binding=binding,
                    parameter=ownership_parameter,
                    candidate_only=True,
                )
            )
        return tuple(findings)
