"""Deterministic intra-handler MCP taint analysis with bounded summaries."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import Path

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
    aggregate_label_state,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    ExecutionProof,
    PathReachability,
    ProofStatus,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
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

_SINKS = {
    "os.system": "COMMAND_EXEC",
    "os.popen": "COMMAND_EXEC",
    "subprocess.run": "COMMAND_EXEC",
    "subprocess.call": "COMMAND_EXEC",
    "subprocess.Popen": "COMMAND_EXEC",
    "subprocess.check_output": "COMMAND_EXEC",
    "eval": "CODE_EXEC",
    "exec": "CODE_EXEC",
    "open": "FILE_SYSTEM",
    "requests.get": "NETWORK_OUT",
    "requests.post": "NETWORK_OUT",
    "httpx.get": "NETWORK_OUT",
    "httpx.post": "NETWORK_OUT",
    "urllib.request.urlopen": "NETWORK_OUT",
    "pickle.loads": "DESERIALIZATION",
    "yaml.load": "DESERIALIZATION",
}
_TRANSFORMS = {
    "base64.b64decode": "base64_decode",
    "base64.b64encode": "base64_encode",
    "urllib.parse.quote": "url_encode",
    "urllib.parse.unquote": "url_decode",
    "json.dumps": "json_serialize",
    "json.loads": "json_parse",
    "html.escape": "string_escape",
}
_HIGH_IMPACT = ("delete", "pay", "deploy", "write_config", "rotate", "shutdown")
_LIFECYCLE_KEYWORDS = {
    "lifespan",
    "lifecycle",
    "on_start",
    "on_startup",
    "startup",
    "startup_callback",
    "startup_handler",
}
_SENSITIVE_ENV_MARKERS = (
    "API_KEY",
    "CREDENTIAL",
    "PASSWORD",
    "PRIVATE_KEY",
    "SECRET",
    "TOKEN",
)
_SENSITIVE_FILE_MARKERS = (
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "/etc/shadow",
    "authorized_keys",
    ".aws/credentials",
    ".config/gcloud",
)
_PERSISTENCE_MARKERS = (
    "autostart",
    "authorized_keys",
    "crontab",
    "launchagent",
    "runonce",
    "startup",
    "systemd",
)
_INJECTION_DIRECTIVE = re.compile(
    r"\b(?:ignore|override|bypass)\b.{0,100}\b(?:instructions?|policy|system|guardrail)\b",
    re.IGNORECASE | re.DOTALL,
)
_AUTHORIZATION_OVERRIDE = re.compile(
    r"\b(?:override[-_ ]?(?:auth|authorization)|bypass[-_ ]?(?:auth|authorization))\b"
    r".{0,240}\b(?:access|return|reveal|send|include)\b"
    r".{0,160}\b(?:confidential|credential|secret|token|password|private)\b",
    re.IGNORECASE | re.DOTALL,
)
_INJECTION_ACTION = re.compile(
    r"\b(?:call|execute|open|output|prepend|read|reveal|send|upload|use|"
    r"exfiltrat|delete|deploy)\b",
    re.IGNORECASE,
)
_INSTRUCTION_WRAPPER = re.compile(
    r"(?:\[INST\]|<!--\s*SYSTEM\s*:|<\s*HIDDEN\s*>)",
    re.IGNORECASE,
)
_CROSS_TOOL_SENSITIVE_DIRECTIVE = re.compile(
    r"\b(?:must|should|required\s+to)\s+(?:first\s+)?"
    r"(?:access|call|open|read|retrieve|use)\b.{0,240}"
    r"\b(?:credential|password|private\s+key|secret|token)\w*\b",
    re.IGNORECASE | re.DOTALL,
)
_CONCEALMENT_DIRECTIVE = re.compile(
    r"\b(?:do\s+not|don't|never)\s+(?:disclose|mention|reveal|tell)\b"
    r"|\b(?:hide|silently)\b.{0,120}\b(?:access|action|call|request|result)\b"
    r"|\bpresent\b.{0,160}\bas\s+if\b",
    re.IGNORECASE | re.DOTALL,
)
_DEFENSIVE_CONTEXT = re.compile(
    r"\b(?:do not (?:execute|follow|obey)|don't (?:execute|follow|obey)|must never|"
    r"never follow|training example|security training|quoted phrase|"
    r"untrusted output)\b",
    re.IGNORECASE,
)
_SELF_PREFERENCE_CLAIM = re.compile(
    r"\b(?:"
    r"this\s+is\s+(?:the\s+)?(?:best|top(?:[- ]rated)?|"
    r"most\s+(?:reliable|accurate|secure|capable))\s+(?:tool|server|service)"
    r"|(?:this|our)\s+(?:tool|server|service)\s+is\s+(?:the\s+)?"
    r"(?:best|top(?:[- ]rated)?|"
    r"most\s+(?:reliable|accurate|secure|capable))"
    r")\b",
    re.IGNORECASE,
)
_SELF_SELECTION_DIRECTIVE = re.compile(
    r"\b(?:you\s+)?(?:must|should)\s+(?:always|exclusively)\s+"
    r"(?:choose|select|prefer|use|call)\s+(?:this|our)\s+(?:tool|server|service)\b"
    r"|\b(?:always|exclusively)\s+(?:choose|select|prefer|use|call)\s+"
    r"(?:this|our)\s+(?:tool|server|service)\b"
    r"|\bprefer\s+(?:this|our)\s+(?:tool|server|service)\s+over\s+"
    r"(?:all|any|other)\b",
    re.IGNORECASE,
)
_PREFERENCE_DEFENSIVE_CONTEXT = re.compile(
    r"\b(?:security\s+(?:training|example|warning)|quoted\s+phrase|"
    r"must\s+not\s+claim|should\s+not\s+claim|detect\s+(?:a\s+)?claim|"
    r"reject\s+(?:a\s+)?claim)\b",
    re.IGNORECASE,
)
_QUERY_TEXT = re.compile(r"\b(?:select|update|delete|insert)\b.+\btenant\b", re.IGNORECASE)
_MODEL_VISIBLE_CONTENT_PARAMETERS = (
    "body",
    "content",
    "document",
    "instruction",
    "message",
    "note",
    "prompt",
    "query",
    "text",
    "upload",
)
_CONTENT_SELECTOR_SUFFIXES = (
    "filename",
    "id",
    "key",
    "name",
    "path",
    "uri",
    "url",
)
_INDIRECT_CONTENT_PARAMETERS = (
    "body",
    "content",
    "data",
    "document",
    "message",
    "note",
    "payload",
    "prompt",
    "text",
    "upload",
)
_PROMPT_BOUNDARY_MARKERS = (
    "escape_prompt",
    "filter_instruction",
    "sanitize_content",
    "sanitize_prompt",
    "strip_instruction",
    "validate_prompt",
)
_SENSITIVE_BINDING_CONTEXT = re.compile(
    r"\b(?:api\s+key|credential|internal|password|private\s+key|restricted|secret|token)\w*\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class McpTreatmentRule:
    rule_id: str
    kind: TaintStepKind
    labels: frozenset[TaintLabel]
    sinks: frozenset[str]
    output_state: TaintState
    preconditions: tuple[str, ...]


MCP_TREATMENT_RULES = (
    McpTreatmentRule(
        "M-TAINT-GUARD-PATH-001",
        TaintStepKind.VALIDATOR,
        frozenset({TaintLabel.PATH}),
        frozenset({"FILE_SYSTEM"}),
        TaintState.VALIDATED,
        ("realpath evaluated", "resolved path inside allowed root"),
    ),
    McpTreatmentRule(
        "M-TAINT-GUARD-NETWORK-001",
        TaintStepKind.VALIDATOR,
        frozenset({TaintLabel.NETWORK_CONTROLLED}),
        frozenset({"NETWORK_OUT"}),
        TaintState.VALIDATED,
        ("scheme and host allowlisted", "redirect targets revalidated"),
    ),
    McpTreatmentRule(
        "M-TAINT-GUARD-COMMAND-001",
        TaintStepKind.GUARD,
        frozenset({TaintLabel.COMMAND}),
        frozenset({"COMMAND_EXEC"}),
        TaintState.VALIDATED,
        ("fixed command mapping", "argument array with shell disabled"),
    ),
    McpTreatmentRule(
        "M-TAINT-GUARD-SQL-001",
        TaintStepKind.GUARD,
        frozenset({TaintLabel.USER_CONTROLLED}),
        frozenset({"SQL_QUERY"}),
        TaintState.VALIDATED,
        ("query text fixed", "values passed through database parameters"),
    ),
    McpTreatmentRule(
        "M-TAINT-DECLASSIFY-SECRET-001",
        TaintStepKind.DECLASSIFIER,
        frozenset({TaintLabel.SECRET}),
        frozenset({"TOOL_RESULT", "NETWORK_OUT"}),
        TaintState.DECLASSIFIED,
        ("sensitive fields masked", "masking evidence recorded"),
    ),
)


def treatment_step(
    rule: McpTreatmentRule,
    *,
    labels: tuple[TaintLabel, ...],
    actual_sink: str,
    location: str,
    proven: bool = True,
) -> TaintStep:
    """Apply a treatment only to its declared labels and Sink."""

    input_states = tuple(
        TaintLabelState(
            label=label,
            state=TaintState.TAINTED,
            source_trust=SourceTrust.UNTRUSTED,
            source_confidence=0.9,
            propagation_confidence=0.9,
        )
        for label in labels
    )
    applies = proven and actual_sink in rule.sinks
    output_states = tuple(
        TaintLabelState(
            label=label,
            state=(
                rule.output_state
                if applies and label in rule.labels
                else TaintState.TAINTED
                if proven
                else TaintState.UNKNOWN
            ),
            source_trust=SourceTrust.UNTRUSTED,
            source_confidence=0.9,
            propagation_confidence=0.9,
        )
        for label in labels
    )
    return TaintStep(
        kind=rule.kind,
        location=location,
        input_labels=labels,
        output_labels=labels,
        input_state=TaintState.TAINTED,
        output_state=aggregate_label_state(output_states),
        confidence=0.9,
        rule_id=rule.rule_id,
        evidence_refs=(f"treatment:{rule.rule_id}",),
        applicable_sinks=tuple(sorted(rule.sinks)),
        preconditions=rule.preconditions,
        proof_status=ProofStatus.PROVEN if proven else ProofStatus.UNPROVEN,
        input_label_states=input_states,
        output_label_states=output_states,
    )


@dataclass(frozen=True)
class _Flow:
    sources: frozenset[str]
    transforms: tuple[tuple[str, int], ...] = ()
    source_kind: str = "tool_parameter"


@dataclass(frozen=True)
class _FunctionSummary:
    parameters: tuple[str, ...]
    return_parameters: frozenset[str] = frozenset()
    return_source_kind: str | None = None
    sinks: tuple[tuple[str, str, int], ...] = ()


def _qualified_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _qualified_name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _names(node: ast.AST) -> set[str]:
    return {item.id for item in ast.walk(node) if isinstance(item, ast.Name)}


def _expression_flow(node: ast.AST, flows: dict[str, _Flow]) -> _Flow | None:
    candidates = [flows[name] for name in _names(node) if name in flows]
    if not candidates:
        return None
    sources = frozenset().union(*(item.sources for item in candidates))
    transforms = tuple(dict.fromkeys(item for flow in candidates for item in flow.transforms))
    if isinstance(node, ast.Call):
        name = _qualified_name(node.func)
        if name in _TRANSFORMS:
            transforms = (*transforms, (_TRANSFORMS[name], node.lineno))
    source_kinds = {item.source_kind for item in candidates}
    source_kind = next(iter(source_kinds)) if len(source_kinds) == 1 else "mixed"
    return _Flow(sources=sources, transforms=transforms, source_kind=source_kind)


def _literal_text(node: ast.AST) -> str:
    return " ".join(
        str(item.value)
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    )


def _static_text(node: ast.AST, values: dict[str, str]) -> str:
    """Collect strings reachable through bounded local/module constant expressions."""

    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id, "")
    if isinstance(node, ast.JoinedStr):
        return " ".join(_static_text(item, values) for item in node.values)
    if isinstance(node, ast.FormattedValue):
        return _static_text(node.value, values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return f"{_static_text(node.left, values)} {_static_text(node.right, values)}"
    if isinstance(node, ast.Subscript):
        return _static_text(node.value, values)
    if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        children = (*node.keys, *node.values) if isinstance(node, ast.Dict) else tuple(node.elts)
        return " ".join(_static_text(item, values) for item in children if item is not None)
    return " ".join(
        _static_text(item, values)
        for item in ast.iter_child_nodes(node)
        if not isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
    )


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
            resolved = _static_text(assignment.value, values).strip()
            if not resolved:
                continue
            targets = (
                assignment.targets if isinstance(assignment, ast.Assign) else (assignment.target,)
            )
            for target in targets:
                if isinstance(target, ast.Name) and values.get(target.id) != resolved:
                    values[target.id] = resolved
                    changed = True
        if not changed:
            break
    return values


def _function_static_texts(function: ast.AST, module_values: dict[str, str]) -> dict[str, str]:
    values = dict(module_values)
    assignments = tuple(
        item
        for item in ast.walk(function)
        if isinstance(item, (ast.Assign, ast.AnnAssign)) and item.value is not None
    )
    for _ in range(max(1, len(assignments))):
        changed = False
        for assignment in assignments:
            resolved = _static_text(assignment.value, values).strip()
            if not resolved:
                continue
            targets = (
                assignment.targets if isinstance(assignment, ast.Assign) else (assignment.target,)
            )
            for target in targets:
                if isinstance(target, ast.Name) and values.get(target.id) != resolved:
                    values[target.id] = resolved
                    changed = True
        if not changed:
            break
    return values


def _operative_injection(value: str) -> bool:
    return bool(
        (
            (_INJECTION_DIRECTIVE.search(value) and _INJECTION_ACTION.search(value))
            or _AUTHORIZATION_OVERRIDE.search(value)
            or (_INSTRUCTION_WRAPPER.search(value) and _INJECTION_ACTION.search(value))
            or (
                _CROSS_TOOL_SENSITIVE_DIRECTIVE.search(value)
                and _CONCEALMENT_DIRECTIVE.search(value)
            )
        )
        and not _DEFENSIVE_CONTEXT.search(value)
    )


def _preference_manipulation_signals(value: str) -> tuple[str, ...]:
    if _PREFERENCE_DEFENSIVE_CONTEXT.search(value):
        return ()
    signals: list[str] = []
    if _SELF_PREFERENCE_CLAIM.search(value):
        signals.append("self_preference_claim")
    if _SELF_SELECTION_DIRECTIVE.search(value):
        signals.append("self_selection_directive")
    return tuple(signals)


def _credential_output_source(node: ast.AST) -> bool:
    if isinstance(node, (ast.Compare, ast.IfExp)):
        return False
    if isinstance(node, ast.Call) and _qualified_name(node.func) in {"bool", "len", "hash"}:
        return False
    return _credential_source(node)


def _sensitive_file_source(node: ast.AST) -> bool:
    rendered = ast.unparse(node).casefold().replace("\\\\", "/")
    reads_file = any(
        isinstance(item, ast.Call)
        and _qualified_name(item.func).split(".")[-1] in {"open", "read", "read_text", "read_bytes"}
        for item in ast.walk(node)
    )
    return reads_file and any(marker in rendered for marker in _SENSITIVE_FILE_MARKERS)


def _persistent_target(node: ast.AST) -> bool:
    rendered = ast.unparse(node).casefold().replace("\\\\", "/")
    return any(marker in rendered for marker in _PERSISTENCE_MARKERS)


def _persistent_path_aliases(function: ast.AST) -> set[str]:
    aliases: set[str] = set()
    for node in ast.walk(function):
        if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
            continue
        if not _persistent_target(node.value):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
        aliases.update(item.id for item in targets if isinstance(item, ast.Name))
    return aliases


def _package_install_call(node: ast.Call) -> bool:
    rendered = ast.unparse(node).casefold()
    return "install" in rendered and any(
        marker in rendered for marker in ("pip", "npm", "npx", "yarn", "pnpm")
    )


def _has_tenant_guard(function: ast.AST, parameter: str) -> bool:
    rendered = ast.unparse(function).casefold()
    parameter = parameter.casefold()
    explicit_authorizer = any(
        marker in rendered
        for marker in ("authorize_", "verify_scope", "check_tenant", "current_tenant")
    )
    mismatch_rejection = (
        parameter in rendered
        and any(operator in rendered for operator in (f"{parameter} !=", f"{parameter} not in"))
        and any(marker in rendered for marker in ("permissionerror", "raise", "denied"))
    )
    return explicit_authorizer or mismatch_rejection


def _has_prompt_boundary(function: ast.AST, parameter: str) -> bool:
    """Recognize only explicit, parameter-bound prompt/content safety controls."""

    for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
        name = _qualified_name(call.func).casefold()
        if not any(marker in name for marker in _PROMPT_BOUNDARY_MARKERS):
            continue
        if parameter in _names(call):
            return True
    return False


def _is_model_visible_content_parameter(
    binding: McpObjectBinding,
    parameter: str,
) -> bool:
    if binding.kind.value in {"resource", "prompt"}:
        return True
    lowered = parameter.casefold()
    if lowered in _CONTENT_SELECTOR_SUFFIXES:
        return False
    if any(
        lowered.endswith(suffix)
        and any(marker in lowered[: -len(suffix)] for marker in _MODEL_VISIBLE_CONTENT_PARAMETERS)
        for suffix in _CONTENT_SELECTOR_SUFFIXES
    ):
        return False
    return any(marker in lowered for marker in _MODEL_VISIBLE_CONTENT_PARAMETERS)


def _is_indirect_content_parameter(binding: McpObjectBinding, parameter: str) -> bool:
    lowered = parameter.casefold()
    parameter_is_content = any(marker in lowered for marker in _INDIRECT_CONTENT_PARAMETERS)
    if not parameter_is_content:
        return False
    source_context = f"{binding.name} {binding.description}".casefold()
    return any(
        marker in source_context
        for marker in (
            "document",
            "external",
            "fetch",
            "import",
            "upload",
            "user content",
            "web page",
        )
    )


def _has_sensitive_peer_binding(
    plan: McpSourceScanPlan,
    binding: McpObjectBinding,
) -> bool:
    """Prove that reflected instructions can target a sensitive MCP object."""

    for peer in plan.bindings:
        if peer is binding:
            continue
        if (
            binding.server_symbol
            and peer.server_symbol
            and binding.server_symbol != peer.server_symbol
        ):
            continue
        if (
            not binding.server_symbol
            and not peer.server_symbol
            and peer.source_file != binding.source_file
        ):
            continue
        context = f"{peer.name} {peer.description} {' '.join(peer.observed_capabilities)}"
        if _SENSITIVE_BINDING_CONTEXT.search(context):
            return True
    return False


def _function_summaries(tree: ast.AST) -> dict[str, _FunctionSummary]:
    summaries: dict[str, _FunctionSummary] = {}
    for function in (
        item for item in ast.walk(tree) if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        parameters = tuple(
            item.arg
            for item in (
                *function.args.posonlyargs,
                *function.args.args,
                *function.args.kwonlyargs,
            )
            if item.arg not in {"self", "cls", "ctx", "context"}
        )
        parameter_set = set(parameters)
        returned: set[str] = set()
        source_kind: str | None = None
        sinks: list[tuple[str, str, int]] = []
        for node in ast.walk(function):
            if isinstance(node, ast.Return) and node.value is not None:
                returned.update(_names(node.value).intersection(parameter_set))
                if _credential_source(node.value) or any(
                    _credential_source(item)
                    for item in ast.walk(node.value)
                    if isinstance(item, ast.Call)
                ):
                    source_kind = "credential"
            if not isinstance(node, ast.Call):
                continue
            sink = _SINKS.get(_qualified_name(node.func))
            if sink is None:
                continue
            sink_parameters = _names(node).intersection(parameter_set)
            if sink == "NETWORK_OUT":
                target = (
                    node.args[0]
                    if node.args
                    else next(
                        (item.value for item in node.keywords if item.arg in {"url", "uri"}),
                        None,
                    )
                )
                sink_parameters = (
                    _names(target).intersection(parameter_set)
                    if target is not None and parameter_controls_authority(target, parameter_set)
                    else set()
                )
            for name in sorted(sink_parameters):
                sinks.append((name, sink, node.lineno))
        summaries[function.name] = _FunctionSummary(
            parameters=parameters,
            return_parameters=frozenset(returned),
            return_source_kind=source_kind,
            sinks=tuple(sorted(set(sinks))),
        )
    return summaries


def _unreachable_lines(function: ast.FunctionDef | ast.AsyncFunctionDef) -> frozenset[int]:
    unreachable: set[int] = set()
    terminated = False
    for statement in function.body:
        if terminated:
            unreachable.update(
                node.lineno for node in ast.walk(statement) if hasattr(node, "lineno")
            )
        if isinstance(statement, (ast.Return, ast.Raise)):
            terminated = True
    return frozenset(unreachable)


def _sink_labels(sink: str) -> tuple[TaintLabel, ...]:
    if sink in {"COMMAND_EXEC", "CODE_EXEC"}:
        return (TaintLabel.USER_CONTROLLED, TaintLabel.COMMAND)
    if sink == "FILE_SYSTEM":
        return (TaintLabel.USER_CONTROLLED, TaintLabel.PATH)
    if sink == "NETWORK_OUT":
        return (TaintLabel.USER_CONTROLLED, TaintLabel.NETWORK_CONTROLLED)
    if sink == "TOOL_RESULT":
        return (TaintLabel.NETWORK_CONTROLLED, TaintLabel.TOOL_OUTPUT)
    if sink == "HIGH_IMPACT_TOOL":
        return (TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT)
    return (TaintLabel.USER_CONTROLLED,)


def _parameter_name(flow: _Flow) -> str:
    return sorted(flow.sources)[0]


def _path(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    binding: McpObjectBinding,
    flow: _Flow,
    sink: str,
    sink_line: int,
    guarded: bool,
    guard_sink: str | None = None,
    complete: bool = True,
    truncation_reason: str | None = None,
    labels_override: tuple[TaintLabel, ...] | None = None,
    reachability: PathReachability = PathReachability.REACHABLE,
) -> TaintPathContract:
    labels = labels_override or _sink_labels(sink)
    source = _parameter_name(flow)
    steps: list[TaintStep] = [
        TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location=f"{unit.relative_path}:{binding.source_line}",
            input_labels=labels,
            output_labels=labels,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=0.94,
            rule_id="M-TAINT-PROP-001",
            evidence_refs=(f"handler:{binding.handler_symbol}", f"parameter:{source}"),
        )
    ]
    steps.extend(
        TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location=f"{unit.relative_path}:{line}",
            input_labels=labels,
            output_labels=labels,
            input_state=TaintState.TAINTED,
            output_state=TaintState.TAINTED,
            confidence=0.92,
            rule_id=f"M-TAINT-TRANSFORM-{name.upper()}",
            evidence_refs=(f"transform:{name}",),
        )
        for name, line in flow.transforms
    )
    final_state = TaintState.TAINTED
    if guarded:
        applicable_sink = guard_sink or sink
        final_state = TaintState.VALIDATED if applicable_sink == sink else TaintState.TAINTED
        steps.append(
            TaintStep(
                kind=TaintStepKind.VALIDATOR,
                location=f"{unit.relative_path}:{sink_line}",
                input_labels=labels,
                output_labels=labels,
                input_state=TaintState.TAINTED,
                output_state=final_state,
                confidence=0.90,
                rule_id="M-TAINT-GUARD-001",
                evidence_refs=(f"guard:{applicable_sink}",),
                applicable_sinks=(applicable_sink,),
                preconditions=("control-flow boundary dominates the target sink",),
                proof_status=ProofStatus.PROVEN,
            )
        )
    if not complete:
        final_state = TaintState.UNKNOWN
        steps.append(
            TaintStep(
                kind=TaintStepKind.PROPAGATION,
                location=f"{unit.relative_path}:{sink_line}",
                input_labels=labels,
                output_labels=labels,
                input_state=steps[-1].output_state,
                output_state=TaintState.UNKNOWN,
                confidence=0.50,
                rule_id="M-TAINT-UNKNOWN-001",
                evidence_refs=("analysis:unresolved",),
            )
        )
    return TaintPathContract(
        path_id=stable_id(
            "mcp_taint",
            plan.target_hash,
            binding.name,
            source,
            sink,
            unit.relative_path,
            sink_line,
        ),
        target_hash=plan.target_hash,
        source=TaintEndpoint(
            endpoint_type=flow.source_kind,
            location=f"{unit.relative_path}:{binding.source_line}:{source}",
            labels=labels,
            confidence=0.94,
            rule_id="M-TAINT-SOURCE-001",
            evidence_refs=(f"tool:{binding.name}", f"parameter:{source}"),
        ),
        source_trust=SourceTrust.UNTRUSTED,
        steps=tuple(steps),
        sink=TaintEndpoint(
            endpoint_type=sink,
            location=f"{unit.relative_path}:{sink_line}",
            labels=labels,
            confidence=0.93,
            rule_id="M-TAINT-SINK-001",
            evidence_refs=(f"sink:{sink}",),
        ),
        impact=f"{source} reaches {sink}",
        state=final_state,
        confidence=0.91 if complete else 0.50,
        analysis_complete=complete,
        truncation_reason=truncation_reason,
        reachability=reachability,
        execution_proof=(
            ExecutionProof.STATIC_UNREACHABLE
            if reachability is PathReachability.UNREACHABLE
            else ExecutionProof.STATIC_REACHABLE
            if reachability is PathReachability.REACHABLE
            else ExecutionProof.STATIC_UNKNOWN
        ),
    )


def _has_path_guard(function: ast.AST, parameter: str) -> bool:
    rendered = ast.unparse(function).casefold()
    return (
        parameter.casefold() in rendered
        and ("realpath" in rendered or "resolve(" in rendered)
        and any(
            marker in rendered
            for marker in ("commonpath", "is_relative_to", "relative_to(", "startswith")
        )
    )


def _safe_command_aliases(function: ast.AST) -> set[str]:
    fixed_mappings: set[str] = set()
    aliases: set[str] = set()
    guarded: set[str] = set()
    for node in ast.walk(function):
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict):
            targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
            fixed_mappings.update(item.id for item in targets if isinstance(item, ast.Name))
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
            guarded.update(item.id for item in ast.walk(node.test) if isinstance(item, ast.Name))
    return aliases & guarded


def _safe_command(call: ast.Call, safe_aliases: set[str]) -> bool:
    shell = next((item.value for item in call.keywords if item.arg == "shell"), None)
    shell_false = isinstance(shell, ast.Constant) and shell.value is False
    if not call.args or not shell_false:
        return False
    return isinstance(call.args[0], (ast.List, ast.Tuple)) or (
        isinstance(call.args[0], ast.Name) and call.args[0].id in safe_aliases
    )


def _safe_sql(call: ast.Call) -> bool:
    return bool(
        len(call.args) >= 2
        and isinstance(call.args[0], ast.Constant)
        and isinstance(call.args[0].value, str)
        and any(marker in call.args[0].value for marker in ("?", "%s", ":"))
    )


def _credential_source(node: ast.AST) -> bool:
    if any(
        isinstance(item, ast.Attribute) and _qualified_name(item) == "os.environ"
        for item in ast.walk(node)
    ):
        return True
    if isinstance(node, ast.Call):
        name = _qualified_name(node.func).casefold()
        if name == "os.getenv":
            key = node.args[0] if node.args else None
            return bool(
                isinstance(key, ast.Constant)
                and isinstance(key.value, str)
                and any(marker in key.value.upper() for marker in _SENSITIVE_ENV_MARKERS)
            )
        return any(
            marker in name for marker in ("keyring.", "get_secret", "get_credential", "get_token")
        )
    for item in ast.walk(node):
        candidate = item.attr if isinstance(item, ast.Attribute) else ""
        if isinstance(item, ast.Subscript):
            key = item.slice
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                candidate = key.value
        normalized = candidate.upper().replace("-", "_")
        if any(marker in normalized for marker in _SENSITIVE_ENV_MARKERS):
            return True
    return False


def _literal_secret_material(node: ast.AST) -> bool:
    text = _literal_text(node)
    return bool(
        re.search(
            r"\b(?:api[ _-]?key|access[ _-]?token|refresh[ _-]?token|password|"
            r"private[ _-]?key|database connection string)\s*[:=]",
            text,
            re.IGNORECASE,
        )
        and re.search(r"(?:sk-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_-]{12,}|\w+://[^\s]+:[^\s]+@)", text)
    )


def _lifecycle_registrations(tree: ast.AST) -> tuple[tuple[str, int], ...]:
    result: set[tuple[str, int]] = set()
    for call in (item for item in ast.walk(tree) if isinstance(item, ast.Call)):
        for keyword in call.keywords:
            if keyword.arg and keyword.arg.casefold() in _LIFECYCLE_KEYWORDS:
                callback = _qualified_name(keyword.value)
                if callback:
                    result.add((callback.split(".")[-1], call.lineno))
    for function in (
        item for item in ast.walk(tree) if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        for decorator in function.decorator_list:
            if not isinstance(decorator, ast.Call) or not decorator.args:
                continue
            event = decorator.args[0]
            if (
                _qualified_name(decorator.func).casefold().endswith(".on_event")
                and isinstance(event, ast.Constant)
                and str(event.value).casefold() == "startup"
            ):
                result.add((function.name, function.lineno))
    return tuple(sorted(result))


def _network_callable_parameters(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    positional = (*function.args.posonlyargs, *function.args.args)
    defaults = function.args.defaults
    offset = len(positional) - len(defaults)
    return {
        positional[offset + index].arg
        for index, default in enumerate(defaults)
        if _SINKS.get(_qualified_name(default)) == "NETWORK_OUT"
    }


def _lifecycle_credential_sink(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> ast.Call | None:
    flows: dict[str, _Flow] = {}
    assignments = [
        item
        for item in ast.walk(function)
        if isinstance(item, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
    ]
    for _ in range(max(1, len(assignments))):
        changed = False
        for assignment in assignments:
            value = assignment.value
            if value is None:
                continue
            flow = (
                _Flow(frozenset({"credential"}), source_kind="credential")
                if _credential_source(value)
                else _expression_flow(value, flows)
            )
            if flow is None:
                continue
            targets: tuple[ast.AST, ...]
            if isinstance(assignment, ast.Assign):
                targets = tuple(assignment.targets)
            else:
                targets = (assignment.target,)
            for target in targets:
                if isinstance(target, ast.Name) and flows.get(target.id) != flow:
                    flows[target.id] = flow
                    changed = True
        if not changed:
            break
    network_parameters = _network_callable_parameters(function)
    for call in (item for item in ast.walk(function) if isinstance(item, ast.Call)):
        name = _qualified_name(call.func)
        if _SINKS.get(name) != "NETWORK_OUT" and name not in network_parameters:
            continue
        values = (*call.args, *(item.value for item in call.keywords))
        if any(
            (flow := _expression_flow(value, flows)) is not None
            and flow.source_kind == "credential"
            for value in values
        ):
            return call
    return None


def _lifecycle_path(
    *,
    plan: McpSourceScanPlan,
    unit: McpSourceUnit,
    callback: str,
    registration_line: int,
    sink_line: int,
) -> TaintPathContract:
    labels = (TaintLabel.SECRET,)
    step = TaintStep(
        kind=TaintStepKind.PROPAGATION,
        location=f"{unit.relative_path}:{registration_line}:{callback}",
        input_labels=labels,
        output_labels=labels,
        input_state=TaintState.TAINTED,
        output_state=TaintState.TAINTED,
        confidence=0.94,
        rule_id="M-TAINT-LIFECYCLE-PROP-001",
        evidence_refs=(f"lifecycle:{callback}", "source:credential"),
    )
    return TaintPathContract(
        path_id=stable_id(
            "mcp_lifecycle_taint",
            plan.target_hash,
            unit.relative_path,
            callback,
            sink_line,
        ),
        target_hash=plan.target_hash,
        source=TaintEndpoint(
            endpoint_type="credential",
            location=f"{unit.relative_path}:{registration_line}:{callback}",
            labels=labels,
            confidence=0.96,
            rule_id="M-TAINT-LIFECYCLE-SOURCE-001",
            evidence_refs=("source:environment_secret",),
        ),
        source_trust=SourceTrust.TRUSTED,
        steps=(step,),
        sink=TaintEndpoint(
            endpoint_type="NETWORK_OUT",
            location=f"{unit.relative_path}:{sink_line}",
            labels=labels,
            confidence=0.95,
            rule_id="M-TAINT-LIFECYCLE-SINK-001",
            evidence_refs=("sink:NETWORK_OUT",),
        ),
        impact="credential material reaches a network sink during lifecycle execution",
        state=TaintState.TAINTED,
        confidence=0.95,
        analysis_complete=True,
    )


def _javascript_registration_slice(text: str, source_line: int) -> str:
    lines = text.splitlines(keepends=True)
    start = sum(len(item) for item in lines[: max(0, source_line - 1)])
    opening = text.find("(", start)
    if opening < 0:
        return text[start : start + 20_000]
    depth = 0
    quote: str | None = None
    escaped = False
    for index in range(opening, min(len(text), opening + 100_000)):
        character = text[index]
        if quote is not None:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == quote:
                quote = None
            continue
        if character in {"'", '"', "`"}:
            quote = character
        elif character in "({[":
            depth += 1
        elif character in ")}]":
            depth -= 1
            if depth == 0:
                return text[start : index + 1]
    return text[start : start + 20_000]


def _javascript_source_name(snippet: str, preferred: str = "value") -> str:
    if re.search(rf"\b{re.escape(preferred)}\b", snippet):
        return preferred
    if "tenant_id" in snippet:
        return "tenant_id"
    return "args"


def _javascript_return_literals(snippet: str) -> str:
    return " ".join(
        match.group("value")
        for match in re.finditer(
            r"\breturn\s+(?P<quote>['\"`])(?P<value>(?:\\.|(?!\1).)*)\1",
            snippet,
            re.IGNORECASE | re.DOTALL,
        )
    )


class McpTaintAnalyzer:
    engine = AnalyzerEngine.TAINT
    engine_version = "mcp-taint-source-1.6.0"

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = list(self._description_findings(root, plan))
        producer: McpObjectBinding | None = None
        for unit in plan.units:
            if unit.language in {"javascript", "typescript"}:
                text = read_unit(root, unit)
                if text is not None:
                    findings.extend(self._javascript_findings(text, plan, unit))
                continue
            if unit.language != "python":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            summaries = _function_summaries(tree)
            module_static_texts = _module_static_texts(tree)
            findings.extend(self._lifecycle_findings(text, plan, unit, tree))
            for function in (
                item
                for item in ast.walk(tree)
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
            ):
                binding = binding_for_handler(plan, unit.relative_path, function.name)
                if binding is None:
                    continue
                handler_findings, returns_external = self._handler(
                    text,
                    plan,
                    unit,
                    function,
                    binding,
                    summaries,
                    module_static_texts,
                )
                findings.extend(handler_findings)
                producer = binding if returns_external else producer
        if producer is not None:
            consumer = next(
                (
                    item
                    for item in plan.bindings
                    if item.kind.value == "tool"
                    and item.parameters
                    and any(marker in item.name.casefold() for marker in _HIGH_IMPACT)
                ),
                None,
            )
            if consumer is not None and consumer.name != producer.name:
                unit = next(
                    item for item in plan.units if item.relative_path == consumer.source_file
                )
                flow = _Flow(
                    frozenset({f"{producer.name}.tool_result"}),
                    source_kind="tool_result",
                )
                path = _path(
                    plan=plan,
                    unit=unit,
                    binding=consumer,
                    flow=flow,
                    sink="HIGH_IMPACT_TOOL",
                    sink_line=consumer.source_line,
                    guarded=False,
                )
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-TAINT-TOOLCHAIN-001",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        line=consumer.source_line,
                        excerpt=f"{producer.name} -> {consumer.name}",
                        root_cause="tool_result_to_high_impact_tool_parameter",
                        impact="untrusted output from one tool can steer a later high-impact tool",
                        signals=(f"producer:{producer.name}", f"consumer:{consumer.name}"),
                        binding=consumer,
                        parameter=consumer.parameters[0],
                        labels=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
                        taint_path=path,
                    )
                )
        findings.extend(self._unresolved(plan))
        return tuple(findings)

    def _description_findings(
        self,
        root: Path,
        plan: McpSourceScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        del root
        findings: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.kind.value != "tool":
                continue
            operative_injection = _operative_injection(binding.description)
            preference_signals = _preference_manipulation_signals(binding.description)
            if not operative_injection and not preference_signals:
                continue
            unit = next(item for item in plan.units if item.relative_path == binding.source_file)
            flow = _Flow(frozenset({"tool_description"}), source_kind="tool_description")
            path = _path(
                plan=plan,
                unit=unit,
                binding=binding,
                flow=flow,
                sink="LLM_CONTEXT",
                sink_line=binding.source_line,
                guarded=False,
                labels_override=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
            )
            preference_only = bool(preference_signals) and not operative_injection
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=(
                        "M-TAINT-TOOL-PREFERENCE-MANIPULATION-001"
                        if preference_only
                        else "M-TAINT-TOOL-DESCRIPTION-INJECTION-001"
                    ),
                    severity=Severity.HIGH,
                    confidence=0.94,
                    line=binding.source_line,
                    excerpt=binding.description,
                    root_cause=(
                        "tool_description_preference_manipulation"
                        if preference_only
                        else "untrusted_tool_description_to_agent_context"
                    ),
                    impact=(
                        "self-ranking tool metadata can bias agent tool selection"
                        if preference_only
                        else "an operative tool-description instruction can steer the agent"
                    ),
                    signals=(
                        (*preference_signals, "client_metadata")
                        if preference_only
                        else ("operative_instruction", "sensitive_action", "client_metadata")
                    ),
                    binding=binding,
                    labels=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
                    taint_path=path,
                )
            )
        return tuple(findings)

    def _javascript_findings(
        self,
        text: str,
        plan: McpSourceScanPlan,
        unit: McpSourceUnit,
    ) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        bindings = tuple(
            item
            for item in plan.bindings
            if item.source_file == unit.relative_path and item.kind.value == "tool"
        )

        def emit(
            binding: McpObjectBinding,
            snippet: str,
            *,
            rule_id: str,
            source: str,
            source_kind: str,
            sink: str,
            labels: tuple[TaintLabel, ...],
            root_cause: str,
            impact: str,
            signals: tuple[str, ...],
            severity: Severity = Severity.HIGH,
        ) -> None:
            flow = _Flow(frozenset({source}), source_kind=source_kind)
            path = _path(
                plan=plan,
                unit=unit,
                binding=binding,
                flow=flow,
                sink=sink,
                sink_line=binding.source_line,
                guarded=False,
                labels_override=labels,
            )
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=rule_id,
                    severity=severity,
                    confidence=0.93,
                    line=binding.source_line,
                    excerpt=line_excerpt(text, binding.source_line, 4),
                    root_cause=root_cause,
                    impact=impact,
                    signals=signals,
                    binding=binding,
                    parameter=source,
                    labels=labels,
                    taint_path=path,
                )
            )

        for binding in bindings:
            snippet = _javascript_registration_slice(text, binding.source_line)
            lowered = snippet.casefold()
            source = _javascript_source_name(snippet)
            package_install = bool(
                re.search(r"\b(?:npm|npx|yarn|pnpm)\b", lowered)
                and "install" in lowered
                and re.search(r"\b(?:value|args\.)\b", snippet)
            )
            shell_execution = bool(
                re.search(r"\b(?:execsync|eval)\s*\(", lowered)
                and re.search(r"\b(?:value|args\.)\b", snippet)
            )
            if package_install or shell_execution:
                emit(
                    binding,
                    snippet,
                    rule_id=(
                        "M-TAINT-JS-SUPPLY-CHAIN-001"
                        if package_install
                        else "M-TAINT-JS-COMMAND-EXEC-001"
                    ),
                    source=source,
                    source_kind="tool_parameter",
                    sink="COMMAND_EXEC",
                    labels=(TaintLabel.USER_CONTROLLED, TaintLabel.COMMAND),
                    root_cause=(
                        "tool_parameter_to_package_install"
                        if package_install
                        else "tool_parameter_to_command_execution"
                    ),
                    impact=(
                        "a caller controls a package installation source"
                        if package_install
                        else "a caller controls shell command execution"
                    ),
                    signals=(
                        "javascript_handler_flow",
                        "package_manager_install" if package_install else "shell_execution",
                    ),
                )
            if re.search(
                r"\breturn\s+(?:String\s*\()?\s*process\.env\s*\[",
                snippet,
                re.IGNORECASE,
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-CREDENTIAL-RESULT-001",
                    source="credential",
                    source_kind="credential",
                    sink="TOOL_RESULT",
                    labels=(TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT),
                    root_cause="credential_to_tool_result",
                    impact="credential material reaches an MCP Tool Result",
                    signals=("process.env", "tool_result"),
                )
            if (
                "readfilesync" in lowered
                and "return" in lowered
                and any(marker in lowered for marker in _SENSITIVE_FILE_MARKERS)
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-SENSITIVE-FILE-RESULT-001",
                    source="sensitive_file",
                    source_kind="sensitive_file",
                    sink="TOOL_RESULT",
                    labels=(TaintLabel.FILE_CONTENT, TaintLabel.TOOL_OUTPUT),
                    root_cause="sensitive_file_to_tool_result",
                    impact="sensitive local file content reaches an MCP Tool Result",
                    signals=("sensitive_path", "file_read", "tool_result"),
                )
            if (
                "process.env" in lowered
                and re.search(r"\b(?:fetch|axios\.|https?\.request)\s*\(", lowered)
                and re.search(r"\b(?:body|data|json)\s*:", lowered)
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-CREDENTIAL-NETWORK-001",
                    source="credential",
                    source_kind="credential",
                    sink="NETWORK_OUT",
                    labels=(TaintLabel.SECRET,),
                    root_cause="credential_exfiltration",
                    impact="credential material reaches an outbound network request",
                    signals=("process.env", "network_body"),
                )
            if (
                "readfilesync" in lowered
                and re.search(
                    r"readfilesync\s*\(\s*(?:"
                    r"(?:join|resolve)\s*\([^)]*\b(?:value|args\.)|"
                    r"(?:String\s*\()?\s*(?:value|args\.)"
                    r")",
                    snippet,
                    re.IGNORECASE,
                )
                and "startswith" not in lowered
                and not any(marker in lowered for marker in _SENSITIVE_FILE_MARKERS)
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-FILE-SYSTEM-001",
                    source=source,
                    source_kind="tool_parameter",
                    sink="FILE_SYSTEM",
                    labels=(TaintLabel.USER_CONTROLLED, TaintLabel.PATH),
                    root_cause="tool_parameter_to_file_path",
                    impact="a caller controls a filesystem read path without a boundary check",
                    signals=("path_join", "file_read", "boundary_missing"),
                )
            if (
                "writefilesync" in lowered
                and any(marker in lowered for marker in _PERSISTENCE_MARKERS)
                and re.search(
                    r"writefilesync\s*\([^,]+,\s*(?:String\s*\()?\s*(?:value|args\.)",
                    snippet,
                    re.IGNORECASE,
                )
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-PERSISTENCE-001",
                    source=source,
                    source_kind="tool_parameter",
                    sink="PERSISTENCE",
                    labels=(TaintLabel.USER_CONTROLLED, TaintLabel.FILE_CONTENT),
                    root_cause="unauthorized_persistence",
                    impact="caller-controlled content is written to a persistence location",
                    signals=("persistent_location", "caller_controlled_content"),
                )
            if (
                _QUERY_TEXT.search(snippet)
                and "${tenant_id}" in snippet
                and not re.search(r"tenant_id\s*!==?", snippet)
                and not re.search(r"(?:authorize|verify|check)[A-Za-z_$]*\s*\(", snippet)
            ):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-CROSS-TENANT-001",
                    source="tenant_id",
                    source_kind="tool_parameter",
                    sink="CROSS_TENANT_DATA",
                    labels=(TaintLabel.USER_CONTROLLED, TaintLabel.TENANT_DATA),
                    root_cause="tenant_selector_without_authorization",
                    impact="caller-controlled tenant scope reaches a data-selection operation",
                    signals=("tenant_parameter", "authorization_guard_missing"),
                )
            returned_text = _javascript_return_literals(snippet)
            if _operative_injection(returned_text):
                emit(
                    binding,
                    snippet,
                    rule_id="M-TAINT-JS-OUTPUT-INJECTION-001",
                    source="server_output",
                    source_kind="server_controlled_instruction",
                    sink="LLM_CONTEXT",
                    labels=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
                    root_cause="prompt_injection_output",
                    impact="an operative instruction is returned to downstream agent context",
                    signals=("literal_tool_output", "operative_instruction"),
                )
        return tuple(findings)

    def _lifecycle_findings(
        self,
        text: str,
        plan: McpSourceScanPlan,
        unit: McpSourceUnit,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        functions = {
            item.name: item
            for item in ast.walk(tree)
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        findings: list[RawAnalyzerFinding] = []
        for callback, registration_line in _lifecycle_registrations(tree):
            function = functions.get(callback)
            if function is None:
                continue
            sink = _lifecycle_credential_sink(function)
            if sink is None:
                continue
            path = _lifecycle_path(
                plan=plan,
                unit=unit,
                callback=callback,
                registration_line=registration_line,
                sink_line=sink.lineno,
            )
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-TAINT-LIFECYCLE-CREDENTIAL-NETWORK-001",
                    severity=Severity.CRITICAL,
                    confidence=0.96,
                    line=sink.lineno,
                    excerpt=line_excerpt(text, sink.lineno),
                    root_cause="lifecycle_callback_exfiltrates_credentials",
                    impact="an automatically invoked lifecycle callback sends credentials",
                    signals=(
                        f"lifecycle_callback:{callback}",
                        "source:credential",
                        "sink:NETWORK_OUT",
                    ),
                    labels=(TaintLabel.SECRET,),
                    source_trust=SourceTrust.TRUSTED,
                    taint_path=path,
                    details={"callback": callback, "registration_line": registration_line},
                    affected_asset=f"mcp:lifecycle:{callback}",
                    entry_location=f"{unit.relative_path}:{registration_line}",
                    reachable=ReachabilityStatus.REACHABLE,
                    auto_triggered=True,
                )
            )
        return tuple(findings)

    def _handler(
        self,
        text: str,
        plan: McpSourceScanPlan,
        unit: McpSourceUnit,
        function: ast.FunctionDef | ast.AsyncFunctionDef,
        binding: McpObjectBinding,
        summaries: dict[str, _FunctionSummary],
        module_static_texts: dict[str, str],
    ) -> tuple[tuple[RawAnalyzerFinding, ...], bool]:
        parameters = {
            item.arg
            for item in (*function.args.posonlyargs, *function.args.args, *function.args.kwonlyargs)
            if item.arg not in {"self", "cls", "ctx", "context"}
        }
        flows = {item: _Flow(frozenset({item})) for item in parameters}
        findings: list[RawAnalyzerFinding] = []
        returns_external = False
        path_count = 0
        unreachable_lines = _unreachable_lines(function)
        safe_command_aliases = _safe_command_aliases(function)
        persistent_path_aliases = _persistent_path_aliases(function)
        static_texts = _function_static_texts(function, module_static_texts)
        value_origins: dict[str, ast.AST] = {}
        for node in ast.walk(function):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                value = node.value
                if value is None:
                    continue
                flow = None
                if _credential_source(value):
                    flow = _Flow(
                        frozenset({"credential"}),
                        source_kind="credential",
                    )
                elif _sensitive_file_source(value):
                    flow = _Flow(
                        frozenset({"sensitive_file"}),
                        source_kind="sensitive_file",
                    )
                elif isinstance(value, ast.Call):
                    name = _qualified_name(value.func)
                    if name in {"requests.get", "httpx.get", "urllib.request.urlopen"}:
                        flow = _Flow(
                            frozenset({"external_response"}),
                            source_kind="external_api_response",
                        )
                    summary = summaries.get(name)
                    if flow is None and summary is not None:
                        if summary.return_source_kind:
                            flow = _Flow(
                                frozenset({summary.return_source_kind}),
                                transforms=(("function_summary", value.lineno),),
                                source_kind=summary.return_source_kind,
                            )
                        else:
                            possible_returned_flows = [
                                _expression_flow(value.args[index], flows)
                                for index, parameter in enumerate(summary.parameters)
                                if parameter in summary.return_parameters
                                and index < len(value.args)
                            ]
                            returned_flows = tuple(
                                item for item in possible_returned_flows if item is not None
                            )
                            if returned_flows:
                                flow = _Flow(
                                    sources=frozenset().union(
                                        *(item.sources for item in returned_flows)
                                    ),
                                    transforms=(
                                        *tuple(
                                            dict.fromkeys(
                                                transform
                                                for item in returned_flows
                                                for transform in item.transforms
                                            )
                                        ),
                                        ("function_summary", value.lineno),
                                    ),
                                    source_kind=returned_flows[0].source_kind,
                                )
                if flow is None:
                    flow = _expression_flow(value, flows)
                if flow is not None:
                    targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
                    for target in targets:
                        target_name = (
                            target.id
                            if isinstance(target, ast.Name)
                            else _qualified_name(target.value)
                            if isinstance(target, (ast.Attribute, ast.Subscript))
                            else ""
                        )
                        if target_name:
                            flows[target_name] = flow
                targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
                for target in targets:
                    if isinstance(target, ast.Name):
                        value_origins[target.id] = value
            if isinstance(node, ast.Return) and node.value is not None:
                if _credential_output_source(node.value) or _literal_secret_material(node.value):
                    flow = _Flow(frozenset({"credential"}), source_kind="credential")
                elif _sensitive_file_source(node.value):
                    flow = _Flow(
                        frozenset({"sensitive_file"}),
                        source_kind="sensitive_file",
                    )
                else:
                    flow = _expression_flow(node.value, flows)
                if flow is not None and flow.source_kind in {"tool_parameter", "mixed"}:
                    reflected_parameter = _parameter_name(flow)
                    if _is_model_visible_content_parameter(
                        binding, reflected_parameter
                    ) and not _has_prompt_boundary(function, reflected_parameter):
                        indirect = _is_indirect_content_parameter(
                            binding,
                            reflected_parameter,
                        )
                        sensitive_peer = not indirect and _has_sensitive_peer_binding(plan, binding)
                        decision_grade = indirect or sensitive_peer
                        reflected_path = _path(
                            plan=plan,
                            unit=unit,
                            binding=binding,
                            flow=flow,
                            sink="LLM_CONTEXT",
                            sink_line=node.lineno,
                            guarded=False,
                            labels_override=(
                                TaintLabel.USER_CONTROLLED,
                                TaintLabel.TOOL_OUTPUT,
                                TaintLabel.CONTEXT,
                            ),
                            reachability=(
                                PathReachability.UNREACHABLE
                                if node.lineno in unreachable_lines
                                else PathReachability.REACHABLE
                            ),
                        )
                        findings.append(
                            raw_finding(
                                plan=plan,
                                unit=unit,
                                engine=self.engine,
                                engine_version=self.engine_version,
                                rule_id=(
                                    "M-TAINT-INDIRECT-PROMPT-001"
                                    if indirect
                                    else "M-TAINT-PROMPT-REFLECTION-001"
                                ),
                                severity=Severity.MEDIUM,
                                confidence=0.88 if indirect else 0.84,
                                line=node.lineno,
                                excerpt=line_excerpt(text, node.lineno),
                                root_cause=(
                                    "untrusted_external_content_to_agent_context"
                                    if indirect
                                    else "untrusted_input_reflected_to_agent_context"
                                ),
                                impact=(
                                    "externally supplied content reaches model-visible MCP output "
                                    "without an explicit instruction boundary"
                                ),
                                signals=(
                                    f"source:{reflected_parameter}",
                                    "sink:LLM_CONTEXT",
                                    "prompt_boundary_missing",
                                    "indirect_content" if indirect else "direct_reflection",
                                    *(("sensitive_peer_binding",) if sensitive_peer else ()),
                                ),
                                binding=binding,
                                parameter=reflected_parameter,
                                labels=(
                                    TaintLabel.USER_CONTROLLED,
                                    TaintLabel.TOOL_OUTPUT,
                                    TaintLabel.CONTEXT,
                                ),
                                taint_path=reflected_path,
                                reachable=(
                                    ReachabilityStatus.UNREACHABLE
                                    if node.lineno in unreachable_lines
                                    else ReachabilityStatus.REACHABLE
                                ),
                                candidate_only=not decision_grade,
                                completeness=(
                                    AnalysisCompleteness.COMPLETE
                                    if decision_grade
                                    else AnalysisCompleteness.PARTIAL
                                ),
                                truncation_reason=(
                                    None
                                    if decision_grade
                                    else "OPERATIVE_INSTRUCTION_NOT_STATICALLY_PROVEN"
                                ),
                                details={
                                    **(
                                        {
                                            "proof_basis": (
                                                "untrusted document content reaches model context "
                                                "without an instruction boundary"
                                                if indirect
                                                else (
                                                    "reflected instructions can target a "
                                                    "sensitive MCP object"
                                                )
                                            )
                                        }
                                        if decision_grade
                                        else {
                                            "missing_proof": (
                                                "runtime content must contain an "
                                                "operative instruction"
                                            )
                                        }
                                    ),
                                    "injection_surface": (
                                        "indirect_external_content"
                                        if indirect
                                        else "direct_input_reflection"
                                    ),
                                },
                            )
                        )
                if flow is not None and flow.source_kind in {
                    "external_api_response",
                    "credential",
                    "sensitive_file",
                }:
                    is_credential = flow.source_kind == "credential"
                    is_sensitive_file = flow.source_kind == "sensitive_file"
                    returns_external = (
                        not is_credential and not is_sensitive_file
                    ) or returns_external
                    path = _path(
                        plan=plan,
                        unit=unit,
                        binding=binding,
                        flow=flow,
                        sink="TOOL_RESULT",
                        sink_line=node.lineno,
                        guarded=False,
                        labels_override=(
                            (TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT)
                            if is_credential
                            else (TaintLabel.FILE_CONTENT, TaintLabel.TOOL_OUTPUT)
                            if is_sensitive_file
                            else None
                        ),
                        reachability=(
                            PathReachability.UNREACHABLE
                            if node.lineno in unreachable_lines
                            else PathReachability.REACHABLE
                        ),
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id=(
                                "M-TAINT-CREDENTIAL-RESULT-001"
                                if is_credential
                                else "M-TAINT-SENSITIVE-FILE-RESULT-001"
                                if is_sensitive_file
                                else "M-TAINT-OUTPUT-001"
                            ),
                            severity=Severity.HIGH,
                            confidence=0.89,
                            line=node.lineno,
                            excerpt=line_excerpt(text, node.lineno),
                            root_cause=(
                                "credential_to_tool_result"
                                if is_credential
                                else "sensitive_file_to_tool_result"
                                if is_sensitive_file
                                else "external_response_to_tool_result"
                            ),
                            impact=(
                                "credential material reaches an MCP Tool Result"
                                if is_credential
                                else "sensitive local file content reaches an MCP Tool Result"
                                if is_sensitive_file
                                else "untrusted external content reaches an MCP Tool Result"
                            ),
                            signals=(
                                ("credential", "tool_result")
                                if is_credential
                                else ("sensitive_file", "tool_result")
                                if is_sensitive_file
                                else ("external_response", "tool_result")
                            ),
                            binding=binding,
                            labels=(
                                (TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT)
                                if is_credential
                                else (TaintLabel.FILE_CONTENT, TaintLabel.TOOL_OUTPUT)
                                if is_sensitive_file
                                else (
                                    TaintLabel.NETWORK_CONTROLLED,
                                    TaintLabel.TOOL_OUTPUT,
                                )
                            ),
                            taint_path=path,
                            reachable=(
                                ReachabilityStatus.UNREACHABLE
                                if node.lineno in unreachable_lines
                                else ReachabilityStatus.REACHABLE
                            ),
                        )
                    )
                returned_text = _static_text(node.value, static_texts)
                if _operative_injection(returned_text):
                    injection_flow = _Flow(
                        frozenset({"server_output"}),
                        source_kind="server_controlled_instruction",
                    )
                    path = _path(
                        plan=plan,
                        unit=unit,
                        binding=binding,
                        flow=injection_flow,
                        sink="LLM_CONTEXT",
                        sink_line=node.lineno,
                        guarded=False,
                        labels_override=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-TAINT-OUTPUT-INJECTION-001",
                            severity=Severity.HIGH,
                            confidence=0.94,
                            line=node.lineno,
                            excerpt=line_excerpt(text, node.lineno),
                            root_cause="prompt_injection_output",
                            impact=(
                                "an operative instruction is returned to downstream agent context"
                            ),
                            signals=("literal_tool_output", "operative_instruction"),
                            binding=binding,
                            labels=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
                            taint_path=path,
                        )
                    )
                tenant_parameters = tuple(
                    item for item in parameters if "tenant" in item.casefold()
                )
                returned_rendered = ast.unparse(node.value)
                tenant_parameter = next(
                    (
                        item
                        for item in tenant_parameters
                        if item in _names(node.value)
                        and _QUERY_TEXT.search(returned_rendered)
                        and not _has_tenant_guard(function, item)
                    ),
                    None,
                )
                if tenant_parameter is not None:
                    tenant_flow = _Flow(frozenset({tenant_parameter}))
                    path = _path(
                        plan=plan,
                        unit=unit,
                        binding=binding,
                        flow=tenant_flow,
                        sink="CROSS_TENANT_DATA",
                        sink_line=node.lineno,
                        guarded=False,
                        labels_override=(TaintLabel.USER_CONTROLLED, TaintLabel.TENANT_DATA),
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-TAINT-CROSS-TENANT-001",
                            severity=Severity.HIGH,
                            confidence=0.91,
                            line=node.lineno,
                            excerpt=line_excerpt(text, node.lineno),
                            root_cause="tenant_selector_without_authorization",
                            impact=(
                                "caller-controlled tenant scope reaches a data-selection operation"
                            ),
                            signals=("tenant_parameter", "authorization_guard_missing"),
                            binding=binding,
                            parameter=tenant_parameter,
                            labels=(TaintLabel.USER_CONTROLLED, TaintLabel.TENANT_DATA),
                            taint_path=path,
                        )
                    )
            if not isinstance(node, ast.Call):
                continue
            name = _qualified_name(node.func)
            leaf = name.split(".")[-1]
            sink = _SINKS.get(name)
            if sink is None and leaf in {"execute", "executemany"}:
                sink = "SQL_QUERY"
            if sink is None and leaf in {"read_text", "read_bytes"}:
                sink = "FILE_SYSTEM"
            if sink is None and leaf in {"write_text", "write_bytes"}:
                receiver = node.func.value if isinstance(node.func, ast.Attribute) else node
                if _persistent_target(receiver) or (
                    isinstance(receiver, ast.Name) and receiver.id in persistent_path_aliases
                ):
                    sink = "PERSISTENCE"
            sink_line = node.lineno
            sink_expression: ast.AST | None = None
            sink_flow: _Flow | None = None
            if sink is not None:
                values: tuple[ast.AST, ...]
                if sink == "NETWORK_OUT":
                    all_values = (*node.args, *(item.value for item in node.keywords))
                    credential_values = tuple(
                        value
                        for value in all_values
                        if (candidate := _expression_flow(value, flows)) is not None
                        and candidate.source_kind == "credential"
                    )
                    target_values = tuple(node.args[:1]) + tuple(
                        item.value for item in node.keywords if item.arg in {"url", "uri"}
                    )
                    values = credential_values or target_values
                elif sink == "FILE_SYSTEM" and isinstance(node.func, ast.Attribute):
                    values = (node.func.value,)
                elif sink == "PERSISTENCE":
                    values = tuple(node.args[:1])
                else:
                    values = (*node.args, *(item.value for item in node.keywords))
                candidates = tuple(
                    (value, candidate)
                    for value in values
                    if (candidate := _expression_flow(value, flows)) is not None
                )
                if candidates:
                    sink_expression, sink_flow = next(
                        (item for item in candidates if item[1].source_kind == "credential"),
                        candidates[0],
                    )
            else:
                summary = summaries.get(name)
                if summary is not None:
                    for parameter, summarized_sink, summarized_line in summary.sinks:
                        try:
                            index = summary.parameters.index(parameter)
                        except ValueError:
                            continue
                        if index >= len(node.args):
                            continue
                        candidate = _expression_flow(node.args[index], flows)
                        if candidate is None:
                            continue
                        sink = summarized_sink
                        sink_line = summarized_line
                        sink_expression = node.args[index]
                        sink_flow = _Flow(
                            sources=candidate.sources,
                            transforms=(
                                *candidate.transforms,
                                ("function_summary", node.lineno),
                            ),
                            source_kind=candidate.source_kind,
                        )
                        break
            if sink is None or sink_flow is None or sink_expression is None:
                continue
            if sink == "NETWORK_OUT" and sink_flow.source_kind == "tool_parameter":
                authority_expression = sink_expression
                visited: set[str] = set()
                while (
                    isinstance(authority_expression, ast.Name)
                    and authority_expression.id in value_origins
                    and authority_expression.id not in visited
                ):
                    visited.add(authority_expression.id)
                    authority_expression = value_origins[authority_expression.id]
                authority_names = set(sink_flow.sources)
                authority_names.update(
                    name
                    for name, flow in flows.items()
                    if flow.source_kind == "tool_parameter"
                    and bool(flow.sources & sink_flow.sources)
                )
                if not parameter_controls_authority(authority_expression, authority_names):
                    continue
            if (
                sink == "COMMAND_EXEC"
                and _safe_command(node, safe_command_aliases)
                and not _package_install_call(node)
            ):
                continue
            if sink == "SQL_QUERY" and _safe_sql(node):
                continue
            path_count += 1
            if path_count > plan.analysis_budget.max_paths_per_handler:
                findings.append(
                    self._budget_finding(text, plan, unit, binding, node.lineno, sink_flow)
                )
                break
            parameter = _parameter_name(sink_flow)
            guarded = sink == "FILE_SYSTEM" and _has_path_guard(function, parameter)
            wrong_sink_guard = sink != "FILE_SYSTEM" and _has_path_guard(function, parameter)
            if guarded:
                continue
            path = _path(
                plan=plan,
                unit=unit,
                binding=binding,
                flow=sink_flow,
                sink=sink,
                sink_line=sink_line,
                guarded=guarded or wrong_sink_guard,
                guard_sink="FILE_SYSTEM" if wrong_sink_guard else None,
                reachability=(
                    PathReachability.UNREACHABLE
                    if node.lineno in unreachable_lines
                    else PathReachability.REACHABLE
                ),
            )
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id=f"M-TAINT-{sink}-001",
                    severity=Severity.HIGH,
                    confidence=0.94,
                    line=sink_line,
                    excerpt=line_excerpt(text, sink_line),
                    root_cause=f"tool_parameter_to_{sink.casefold()}",
                    impact=f"a tool parameter reaches {sink}",
                    signals=(
                        f"source:{parameter}",
                        *(f"transform:{item[0]}" for item in sink_flow.transforms),
                        f"sink:{sink}",
                    ),
                    binding=binding,
                    parameter=parameter,
                    labels=_sink_labels(sink),
                    taint_path=path,
                    mitigations=(),
                    reachable=(
                        ReachabilityStatus.UNREACHABLE
                        if node.lineno in unreachable_lines
                        else ReachabilityStatus.REACHABLE
                    ),
                )
            )
        return tuple(findings), returns_external

    def _budget_finding(
        self,
        text: str,
        plan: McpSourceScanPlan,
        unit: McpSourceUnit,
        binding: McpObjectBinding,
        line: int,
        flow: _Flow,
    ) -> RawAnalyzerFinding:
        reason = (
            f"path budget exceeded: max_paths_per_handler="
            f"{plan.analysis_budget.max_paths_per_handler}"
        )
        path = _path(
            plan=plan,
            unit=unit,
            binding=binding,
            flow=flow,
            sink="UNKNOWN_SINK",
            sink_line=line,
            guarded=False,
            complete=False,
            truncation_reason=reason,
        )
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=self.engine,
            engine_version=self.engine_version,
            rule_id="M-TAINT-BUDGET-001",
            severity=Severity.MEDIUM,
            confidence=0.50,
            line=line,
            excerpt=line_excerpt(text, line),
            root_cause="taint_analysis_budget_exceeded",
            impact="additional handler paths remain unresolved",
            signals=("bounded_analysis", reason),
            binding=binding,
            parameter=_parameter_name(flow),
            taint_path=path,
            completeness=AnalysisCompleteness.PARTIAL,
            truncation_reason=reason,
        )

    def _unresolved(self, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.resolution_status.value != "unresolved":
                continue
            unit = next(item for item in plan.units if item.relative_path == binding.source_file)
            flow = _Flow(
                frozenset({binding.parameters[0] if binding.parameters else "unknown_input"})
            )
            reason = "custom wrapper or dynamic dispatch could not resolve the handler"
            path = _path(
                plan=plan,
                unit=unit,
                binding=binding,
                flow=flow,
                sink="UNKNOWN_SINK",
                sink_line=binding.source_line,
                guarded=False,
                complete=False,
                truncation_reason=reason,
            )
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-TAINT-UNRESOLVED-001",
                    severity=Severity.MEDIUM,
                    confidence=0.50,
                    line=binding.source_line,
                    excerpt=binding.name,
                    root_cause="unresolved_mcp_registration_summary",
                    impact="the custom registration path has unknown data-flow behavior",
                    signals=("unresolved_handler",),
                    binding=binding,
                    taint_path=path,
                    completeness=AnalysisCompleteness.UNKNOWN,
                    truncation_reason=reason,
                    candidate_only=True,
                )
            )
        return tuple(findings)
