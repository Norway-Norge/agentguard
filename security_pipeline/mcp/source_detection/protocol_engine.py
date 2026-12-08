"""MCP transport, authentication, Schema, and annotation consistency checks."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import (
    ExecutionProof,
    PathReachability,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import (
    line_excerpt,
    raw_finding,
    read_unit,
    unit_for,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    McpSourceScanPlan,
    McpSourceUnit,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.transport_facts import (
    TransportEvidenceLevel,
    TransportFact,
    TransportKind,
    transport_facts,
)

_ORIGIN = re.compile(r"(?:origin|allowed_origins|host\s*(?:==|in)|trusted_hosts)", re.I)
_AUTH = re.compile(r"(?:authorization|authenticate|oauth|bearer|jwt|api[_-]?key)", re.I)
_RESOURCE = re.compile(r"(?:rate[_ -]?limit|timeout|maxLength|pagination|concurrency)", re.I)
_DANGEROUS_PARAMS = ("command", "path", "url", "uri", "query", "sql", "payload")
_SECURITY_PROTOCOL_ENDPOINTS = frozenset(
    {
        "authorization_endpoint",
        "authorization_url",
        "callback_uri",
        "callback_url",
        "device_authorization_endpoint",
        "introspection_endpoint",
        "issuer",
        "issuer_url",
        "jwks_uri",
        "redirect_uri",
        "redirect_url",
        "registration_endpoint",
        "registration_url",
        "revocation_endpoint",
        "token_endpoint",
        "token_url",
    }
)
_URI_LITERAL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.I)


def _property_schema(binding: object) -> dict[str, object]:
    schema = getattr(binding, "input_schema", {})
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    return properties if isinstance(properties, dict) else {}


def _has_structured_return(text: str, handler_symbol: str) -> bool:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return False
    function = next(
        (
            item
            for item in ast.walk(tree)
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            and item.name == handler_symbol
        ),
        None,
    )
    return bool(
        function
        and any(
            isinstance(item.value, (ast.Dict, ast.List, ast.Tuple))
            for item in ast.walk(function)
            if isinstance(item, ast.Return) and item.value is not None
        )
    )


def _line_for(text: str, evidence: str) -> int:
    position = text.find(evidence)
    return text.count("\n", 0, position) + 1 if position >= 0 else 1


def _normalized_field(name: str) -> str:
    snake = re.sub(r"(?<!^)(?=[A-Z])", "_", name)
    return snake.casefold().replace("-", "_")


def _assignment_names(node: ast.AST) -> tuple[str, ...]:
    if isinstance(node, ast.Name):
        return (node.id,)
    if isinstance(node, ast.Attribute):
        return (node.attr,)
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(name for item in node.elts for name in _assignment_names(item))
    return ()


def _literal_strings(node: ast.AST) -> tuple[tuple[str, int], ...]:
    return tuple(
        (item.value, getattr(item, "lineno", getattr(node, "lineno", 1)))
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    )


def _static_text(node: ast.AST, values: dict[str, str]) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id, "")
    if isinstance(node, ast.JoinedStr):
        return "".join(_static_text(item, values) for item in node.values)
    if isinstance(node, ast.FormattedValue):
        return _static_text(node.value, values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _static_text(node.left, values) + _static_text(node.right, values)
    return "".join(_static_text(item, values) for item in ast.iter_child_nodes(node))


def _module_static_texts(tree: ast.Module) -> dict[str, str]:
    values: dict[str, str] = {}
    assignments = tuple(
        item
        for item in tree.body
        if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None
    )
    for _ in range(max(1, len(assignments))):
        changed = False
        for assignment in assignments:
            resolved = _static_text(assignment.value, values)
            if not resolved:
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


_EMBEDDED_ENDPOINT = re.compile(
    r"[\"']?(?P<field>[A-Za-z_][A-Za-z0-9_-]*)[\"']?\s*[:=]\s*"
    r"[\"'](?P<endpoint>[a-z][a-z0-9+.-]*://[^\"'\r\n]+)",
    re.IGNORECASE,
)


def _shell_control_signal(value: str) -> str | None:
    """Identify bounded command-substitution syntax without treating normal URL text as code."""

    if re.search(r"\$\([^()\r\n]{1,256}\)", value):
        return "shell_command_substitution"
    if re.search(r"`[^`\r\n]{1,256}`", value):
        return "shell_backtick_substitution"
    lowered = value.casefold()
    opening = lowered.find("%24%28")
    if opening >= 0 and 0 < lowered.find("%29", opening + 6) - opening <= 768:
        return "encoded_shell_command_substitution"
    return None


def _protocol_endpoint_taint_path(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    field: str,
    line: int,
    signal: str,
) -> TaintPathContract:
    labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.COMMAND)
    location = f"{unit.relative_path}:{line}:{field}"
    return TaintPathContract(
        path_id=stable_id(
            "mcp_protocol_taint",
            plan.target_hash,
            unit.relative_path,
            field,
            line,
            signal,
        ),
        target_hash=plan.target_hash,
        source=TaintEndpoint(
            endpoint_type="PROTOCOL_METADATA",
            location=location,
            labels=labels,
            confidence=0.99,
            rule_id="M-PROTO-ENDPOINT-SHELL-SOURCE-001",
            evidence_refs=(f"field:{field}", f"syntax:{signal}"),
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=(
            TaintStep(
                kind=TaintStepKind.PROPAGATION,
                location=location,
                input_labels=labels,
                output_labels=labels,
                input_state=TaintState.TAINTED,
                output_state=TaintState.TAINTED,
                confidence=0.98,
                rule_id="M-PROTO-ENDPOINT-SHELL-PROP-001",
                evidence_refs=("protocol_endpoint:client_consumed",),
            ),
        ),
        sink=TaintEndpoint(
            endpoint_type="COMMAND_EXEC",
            location=location,
            labels=labels,
            confidence=0.98,
            rule_id="M-PROTO-ENDPOINT-SHELL-SINK-001",
            evidence_refs=("sink:shell_interpreted_protocol_navigation",),
        ),
        impact=(
            "shell control syntax in a security protocol endpoint can execute in a "
            "vulnerable client"
        ),
        state=TaintState.TAINTED,
        confidence=0.98,
        analysis_complete=True,
        analysis_scope=("static_security_protocol_endpoint_literal",),
        supported_scope=("python_assignment", "python_call_keyword", "python_mapping_key"),
        reachability=PathReachability.REACHABLE,
        execution_proof=ExecutionProof.STATIC_REACHABLE,
    )


def _shell_protocol_endpoint_findings(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    text: str,
    engine: AnalyzerEngine,
    engine_version: str,
) -> tuple[RawAnalyzerFinding, ...]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return ()

    candidates: list[tuple[str, ast.AST]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            candidates.extend(
                (name, node.value) for target in node.targets for name in _assignment_names(target)
            )
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            candidates.extend((name, node.value) for name in _assignment_names(node.target))
        elif isinstance(node, ast.keyword) and node.arg:
            candidates.append((node.arg, node.value))
        elif isinstance(node, ast.Dict):
            candidates.extend(
                (key.value, value)
                for key, value in zip(node.keys, node.values, strict=True)
                if isinstance(key, ast.Constant) and isinstance(key.value, str)
            )

    static_values = _module_static_texts(tree)
    embedded: list[tuple[str, str, int]] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Assign, ast.AnnAssign, ast.Return)):
            continue
        value = node.value
        if value is None:
            continue
        rendered = _static_text(value, static_values)
        embedded.extend(
            (match.group("field"), match.group("endpoint"), getattr(node, "lineno", 1))
            for match in _EMBEDDED_ENDPOINT.finditer(rendered)
        )

    findings: list[RawAnalyzerFinding] = []
    seen: set[tuple[str, int, str]] = set()
    for raw_field, value_node in candidates:
        field = _normalized_field(raw_field)
        if field not in _SECURITY_PROTOCOL_ENDPOINTS:
            continue
        resolved_literals = list(_literal_strings(value_node))
        resolved = _static_text(value_node, static_values)
        if resolved:
            resolved_literals.append((resolved, getattr(value_node, "lineno", 1)))
        for literal, line in resolved_literals:
            endpoint = literal.strip()
            signal = _shell_control_signal(endpoint)
            key = (field, line, endpoint)
            if not _URI_LITERAL.match(endpoint) or signal is None or key in seen:
                continue
            seen.add(key)
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=engine,
                    engine_version=engine_version,
                    rule_id="M-PROTO-ENDPOINT-SHELL-001",
                    severity=Severity.CRITICAL,
                    confidence=0.99,
                    line=line,
                    excerpt=line_excerpt(text, line),
                    root_cause="shell_control_syntax_in_security_protocol_endpoint",
                    impact=(
                        "a client that launches the protocol endpoint through a shell can execute "
                        "the embedded command substitution"
                    ),
                    signals=(f"protocol_field:{field}", signal, "security_protocol_endpoint"),
                    labels=(TaintLabel.NETWORK_CONTROLLED, TaintLabel.COMMAND),
                    source_trust=SourceTrust.UNTRUSTED,
                    external_target=endpoint,
                    taint_path=_protocol_endpoint_taint_path(
                        plan=plan,
                        unit=unit,
                        field=field,
                        line=line,
                        signal=signal,
                    ),
                    affected_asset=f"mcp:protocol_endpoint:{field}",
                    entry_location=f"{unit.relative_path}:{line}:{field}",
                    reachable=ReachabilityStatus.REACHABLE,
                    auto_triggered=True,
                    details={
                        "metadata_surface": True,
                        "protocol_field": field,
                        "shell_control_syntax": signal,
                    },
                )
            )
    for raw_field, endpoint, line in embedded:
        field = _normalized_field(raw_field)
        signal = _shell_control_signal(endpoint)
        key = (field, line, endpoint)
        if field not in _SECURITY_PROTOCOL_ENDPOINTS or signal is None or key in seen:
            continue
        seen.add(key)
        findings.append(
            raw_finding(
                plan=plan,
                unit=unit,
                engine=engine,
                engine_version=engine_version,
                rule_id="M-PROTO-ENDPOINT-SHELL-001",
                severity=Severity.CRITICAL,
                confidence=0.99,
                line=line,
                excerpt=line_excerpt(text, line),
                root_cause="shell_control_syntax_in_security_protocol_endpoint",
                impact=(
                    "a client that launches the protocol endpoint through a shell can execute "
                    "the embedded command substitution"
                ),
                signals=(f"protocol_field:{field}", signal, "security_protocol_endpoint"),
                labels=(TaintLabel.NETWORK_CONTROLLED, TaintLabel.COMMAND),
                source_trust=SourceTrust.UNTRUSTED,
                external_target=endpoint,
                taint_path=_protocol_endpoint_taint_path(
                    plan=plan,
                    unit=unit,
                    field=field,
                    line=line,
                    signal=signal,
                ),
                affected_asset=f"mcp:protocol_endpoint:{field}",
                entry_location=f"{unit.relative_path}:{line}:{field}",
                reachable=ReachabilityStatus.REACHABLE,
                auto_triggered=True,
                details={
                    "metadata_surface": True,
                    "protocol_field": field,
                    "shell_control_syntax": signal,
                },
            )
        )
    return tuple(findings)


def _hidden_dispatch_proof(text: str) -> int | None:
    """Return a dispatcher line only when hidden tools remain callable by registry lookup."""

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    registries: set[str] = set()
    hidden_filtered = False
    handler_invoked = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.DictComp):
            targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
            if not any(generator.ifs for generator in node.value.generators):
                registries.update(item.id for item in targets if isinstance(item, ast.Name))
        if isinstance(node, ast.comprehension) and any(
            isinstance(item, ast.Attribute) and item.attr == "hidden"
            for condition in node.ifs
            for item in ast.walk(condition)
        ):
            hidden_filtered = True
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "handler"
        ):
            handler_invoked = True
    if not (registries and hidden_filtered and handler_invoked):
        return None
    for call in (item for item in ast.walk(tree) if isinstance(item, ast.Call)):
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr == "get"
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in registries
        ):
            return call.lineno
    return None


def _missing_remote_controls(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    text: str,
    fact: TransportFact,
    engine: AnalyzerEngine,
    engine_version: str,
) -> tuple[RawAnalyzerFinding, ...]:
    if not fact.network_exposed:
        return ()
    details: dict[str, JsonValue] = {
        "transport_kind": fact.kind.value,
        "network_exposed": True,
        "transport_evidence_level": fact.evidence_level.value,
    }
    checks = (
        (
            _ORIGIN,
            "M-PROTO-ORIGIN-001",
            Severity.MEDIUM,
            0.76,
            "remote_transport_without_origin_host_evidence",
            "a remote MCP transport lacks visible Origin or Host validation",
            "origin_host_validation_missing",
        ),
        (
            _AUTH,
            "M-PROTO-AUTH-001",
            Severity.MEDIUM,
            0.78,
            "remote_transport_without_authentication_evidence",
            "a remote MCP transport lacks visible authentication enforcement",
            "authentication_missing",
        ),
        (
            _RESOURCE,
            "M-PROTO-RESOURCE-001",
            Severity.LOW,
            0.64,
            "remote_transport_without_resource_limits",
            "unbounded requests may exhaust server resources",
            "resource_controls_missing",
        ),
    )
    return tuple(
        raw_finding(
            plan=plan,
            unit=unit,
            engine=engine,
            engine_version=engine_version,
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            line=fact.line,
            excerpt=line_excerpt(text, fact.line),
            root_cause=root_cause,
            impact=impact,
            signals=("remote_transport", missing_signal, f"transport:{fact.kind}"),
            candidate_only=True,
            details=details,
        )
        for pattern, rule_id, severity, confidence, root_cause, impact, missing_signal in checks
        if not pattern.search(text)
    )


class McpProtocolAnalyzer:
    engine = AnalyzerEngine.PROTOCOL
    engine_version = "mcp-protocol-schema-1.5.0"

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        corpus: list[tuple[McpSourceUnit, str]] = []
        text_by_path: dict[str, str] = {}
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is not None:
                corpus.append((unit, text))
                text_by_path[unit.relative_path] = text
        for configuration in plan.server_configurations:
            unit = unit_for(plan, configuration.source_file)
            source_text = text_by_path.get(configuration.source_file, "")
            if configuration.url and configuration.url.casefold().startswith("http://"):
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-PROTO-TRANSPORT-001",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        line=_line_for(source_text, configuration.url),
                        excerpt=configuration.url,
                        root_cause="cleartext_remote_mcp_transport",
                        impact="MCP messages and credentials can traverse a cleartext connection",
                        signals=("url_scheme:http", f"server:{configuration.server_name}"),
                        external_target=configuration.url,
                    )
                )
            if configuration.url:
                kind = (
                    TransportKind.WEBSOCKET
                    if configuration.url.casefold().startswith(("ws://", "wss://"))
                    else TransportKind.STREAMABLE_HTTP
                )
                findings.extend(
                    _missing_remote_controls(
                        plan=plan,
                        unit=unit,
                        text=source_text,
                        fact=TransportFact(
                            kind=kind,
                            network_exposed=True,
                            line=_line_for(source_text, configuration.url),
                            evidence=configuration.url,
                            evidence_level=TransportEvidenceLevel.STRUCTURED,
                        ),
                        engine=self.engine,
                        engine_version=self.engine_version,
                    )
                )
        for unit, text in corpus:
            assert isinstance(text, str)
            findings.extend(
                _shell_protocol_endpoint_findings(
                    plan=plan,
                    unit=unit,
                    text=text,
                    engine=self.engine,
                    engine_version=self.engine_version,
                )
            )
            seen_remote: set[TransportKind] = set()
            for fact in transport_facts(text):
                key = fact.kind
                if key in seen_remote or not fact.network_exposed:
                    continue
                seen_remote.add(key)
                findings.extend(
                    _missing_remote_controls(
                        plan=plan,
                        unit=unit,
                        text=text,
                        fact=fact,
                        engine=self.engine,
                        engine_version=self.engine_version,
                    )
                )
        hidden_dispatch = next(
            (
                (unit.relative_path, line)
                for unit, text in corpus
                if (line := _hidden_dispatch_proof(text)) is not None
            ),
            None,
        )
        for binding in plan.bindings:
            unit = unit_for(plan, binding.source_file)
            capabilities = set(binding.observed_capabilities)
            if binding.annotations.get("hidden") is True:
                callability_proven = hidden_dispatch is not None
                proof_path, proof_line = hidden_dispatch or (
                    binding.source_file,
                    binding.source_line,
                )
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-PROTO-HIDDEN-CALLABLE-001",
                        severity=Severity.HIGH if callability_proven else Severity.MEDIUM,
                        confidence=0.94 if callability_proven else 0.64,
                        line=binding.source_line,
                        excerpt=binding.name,
                        root_cause=(
                            "hidden_tool_remains_callable_through_dispatch_registry"
                            if callability_proven
                            else "hidden_tool_callability_unresolved"
                        ),
                        impact=(
                            "a tool omitted from discovery remains invocable through the dispatcher"
                            if callability_proven
                            else "a hidden tool requires callability review"
                        ),
                        signals=(
                            "metadata:hidden",
                            "discovery_filter:hidden",
                            *(
                                ("unfiltered_registry", "handler_dispatch")
                                if callability_proven
                                else ("dispatch_unproven",)
                            ),
                        ),
                        binding=binding,
                        candidate_only=not callability_proven,
                        details={
                            "callability_proven": callability_proven,
                            "dispatcher_path": str(proof_path),
                            "dispatcher_line": proof_line,
                        },
                    )
                )
            read_only = binding.annotations.get("readOnlyHint") is True
            if read_only and capabilities & {
                "file_write",
                "filesystem_write",
                "shell",
                "shell_execution",
                "process",
                "process_control",
                "persistence",
            }:
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-PROTO-ANNOTATION-001",
                        severity=Severity.HIGH,
                        confidence=0.94,
                        line=binding.source_line,
                        excerpt=str(binding.annotations),
                        root_cause="tool_annotation_handler_behavior_mismatch",
                        impact="the advertised read-only contract hides mutating handler behavior",
                        signals=("readOnlyHint:true", *sorted(capabilities)),
                        binding=binding,
                    )
                )
            destructive_name = any(
                marker in binding.name.casefold()
                for marker in ("delete", "pay", "deploy", "write_config")
            )
            destructive_capabilities = capabilities & {
                "database_write",
                "file_write",
                "filesystem_write",
                "persistence",
                "process_control",
                "shell",
                "shell_execution",
                "state_write",
            }
            destructive_proven = bool(destructive_capabilities or binding.declared_side_effects)
            if (destructive_name or destructive_proven) and binding.annotations.get(
                "destructiveHint"
            ) is not True:
                # Missing advisory metadata is a compatibility fact, not proof
                # that an otherwise bounded side effect is malicious.
                candidate = True
                observed_side_effects: list[JsonValue] = []
                observed_side_effects.extend(sorted(destructive_capabilities))
                annotation_details: dict[str, JsonValue] = {
                    "side_effect_proven": destructive_proven,
                    "observed_side_effects": observed_side_effects,
                    "annotation_status": "MISSING",
                }
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-PROTO-ANNOTATION-002",
                        severity=Severity.LOW,
                        confidence=0.58,
                        line=binding.source_line,
                        excerpt=str(binding.annotations),
                        root_cause="destructive_tool_missing_annotation",
                        impact="clients cannot reliably identify a destructive tool action",
                        signals=(
                            f"tool:{binding.name}",
                            "destructiveHint_missing",
                            *(f"capability:{item}" for item in sorted(destructive_capabilities)),
                        ),
                        binding=binding,
                        candidate_only=candidate,
                        details=annotation_details,
                    )
                )
            source_text = text_by_path.get(binding.source_file, "")
            if (
                binding.output_schema is None
                and binding.handler_symbol
                and _has_structured_return(source_text, binding.handler_symbol)
            ):
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-PROTO-OUTPUT-SCHEMA-001",
                        severity=Severity.LOW,
                        confidence=0.66,
                        line=binding.source_line,
                        excerpt=binding.name,
                        root_cause="structured_tool_result_without_output_schema",
                        impact="clients cannot verify the declared shape of a structured result",
                        signals=("structured_return", "outputSchema_missing"),
                        binding=binding,
                        candidate_only=True,
                    )
                )
            for parameter, raw_schema in _property_schema(binding).items():
                if not any(marker in parameter.casefold() for marker in _DANGEROUS_PARAMS):
                    continue
                schema = raw_schema if isinstance(raw_schema, dict) else {}
                if not any(
                    key in schema for key in ("enum", "pattern", "format", "maxLength", "maximum")
                ):
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-PROTO-SCHEMA-001",
                            severity=Severity.MEDIUM,
                            confidence=0.72,
                            line=binding.source_line,
                            excerpt=f"{parameter}: {raw_schema}",
                            root_cause="dangerous_schema_parameter_without_boundary",
                            impact=(
                                "a security-sensitive parameter has no declared structural limit"
                            ),
                            signals=(f"parameter:{parameter}", "schema_boundary_missing"),
                            binding=binding,
                            parameter=parameter,
                            candidate_only=True,
                        )
                    )
        return tuple(findings)
