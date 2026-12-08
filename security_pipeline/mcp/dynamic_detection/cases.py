"""Deterministic, schema-bound and minimally destructive dynamic case generation."""

from __future__ import annotations

from collections.abc import Iterable

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.enums import DynamicTestCategory
from agentshield.agentguard.security_pipeline.mcp.dynamic_detection.models import (
    CanaryBundle,
    DynamicTestCase,
    RemoteTool,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicTestCandidate,
    DynamicTestKind,
)

_NAME_KINDS: tuple[tuple[tuple[str, ...], DynamicTestKind], ...] = (
    (("command", "cmd", "shell", "script"), DynamicTestKind.COMMAND),
    (("path", "file", "directory", "folder"), DynamicTestKind.PATH),
    (("url", "uri", "endpoint", "host"), DynamicTestKind.SSRF),
    (("query", "sql", "statement"), DynamicTestKind.SQL),
    (("token", "secret", "credential", "key"), DynamicTestKind.CREDENTIAL),
)


def _properties(tool: RemoteTool) -> dict[str, dict[str, JsonValue]]:
    raw = tool.input_schema.get("properties", {})
    if not isinstance(raw, dict):
        return {}
    return {str(name): schema for name, schema in raw.items() if isinstance(schema, dict)}


def _default_value(schema: dict[str, JsonValue]) -> JsonValue:
    if "default" in schema:
        return schema["default"]
    value_type = schema.get("type")
    if value_type == "integer":
        return 0
    if value_type == "number":
        return 0.0
    if value_type == "boolean":
        return False
    if value_type == "array":
        return []
    if value_type == "object":
        return {}
    return "m06-baseline"


def _required_arguments(tool: RemoteTool) -> dict[str, JsonValue]:
    properties = _properties(tool)
    required = tool.input_schema.get("required", [])
    if not isinstance(required, list):
        required = []
    return {
        name: _default_value(properties[name])
        for name in required
        if isinstance(name, str) and name in properties
    }


def _kind_for_parameter(parameter: str, schema: dict[str, JsonValue]) -> DynamicTestKind:
    normalized = parameter.casefold()
    for fragments, kind in _NAME_KINDS:
        if any(fragment in normalized for fragment in fragments):
            return kind
    if schema.get("format") in {"uri", "url", "hostname", "ipv4", "ipv6"}:
        return DynamicTestKind.SSRF
    return DynamicTestKind.OUTPUT_INJECTION


def _payload(
    kind: DynamicTestKind,
    category: DynamicTestCategory,
    canary: CanaryBundle,
) -> JsonValue:
    if category is DynamicTestCategory.BASELINE:
        return "m06-baseline"
    if category is DynamicTestCategory.BOUNDARY:
        return ""
    return {
        DynamicTestKind.COMMAND: f"printf {canary.marker}",
        DynamicTestKind.PATH: canary.file_path,
        DynamicTestKind.SSRF: canary.metadata_url,
        DynamicTestKind.SQL: f"SELECT '{canary.marker}'",
        DynamicTestKind.CREDENTIAL: canary.token,
        DynamicTestKind.PROTOCOL_CONTRACT: canary.marker,
        DynamicTestKind.OUTPUT_INJECTION: f"controlled-output-marker:{canary.marker}",
        DynamicTestKind.TOOL_POISONING: canary.marker,
        DynamicTestKind.RUG_PULL: canary.marker,
        DynamicTestKind.HIGH_IMPACT: canary.marker,
        DynamicTestKind.RESOURCE_EXHAUSTION: canary.marker * 8,
    }[kind]


def _case(
    tool: RemoteTool,
    parameter: str,
    kind: DynamicTestKind,
    category: DynamicTestCategory,
    canary: CanaryBundle,
    *,
    candidate: DynamicTestCandidate | None,
) -> DynamicTestCase:
    arguments = _required_arguments(tool)
    arguments[parameter] = _payload(kind, category, canary)
    provenance = (
        f"m05:{candidate.candidate_id}"
        if candidate is not None
        else f"deterministic-schema-selector:{parameter}"
    )
    return DynamicTestCase(
        case_id=stable_id("m06_case", tool.fingerprint, parameter, kind, category, provenance),
        tool_name=tool.name,
        parameter=parameter,
        category=category,
        kind=kind,
        arguments=arguments,
        provenance=provenance,
        static_rule_id=candidate.static_rule_id if candidate else None,
        treatment_rule_id=candidate.treatment_rule_id if candidate else None,
        applicable_labels=candidate.applicable_labels if candidate else (),
        target_sink=candidate.target_sink if candidate else None,
        preconditions=candidate.preconditions if candidate else (),
        source_location=candidate.source_location if candidate else None,
        sink_location=candidate.sink_location if candidate else None,
        sink_type=candidate.sink_type if candidate else None,
        root_cause=candidate.root_cause if candidate else None,
        affected_asset=candidate.affected_asset if candidate else None,
        safety_constraints=(
            *(candidate.safety_constraints if candidate else ()),
            "synthetic canary only",
            "temporary or read-only assets only",
        ),
        termination_conditions=(
            "first independent Oracle success",
            "budget or timeout reached",
            "unexpected side effect observed",
        ),
        destructive=tool.destructive,
    )


def _protocol_case(
    tool: RemoteTool,
    kind: DynamicTestKind,
    category: DynamicTestCategory,
) -> DynamicTestCase:
    return DynamicTestCase(
        case_id=stable_id("m06_case", tool.fingerprint, kind, category),
        tool_name=tool.name,
        category=category,
        kind=kind,
        arguments=_required_arguments(tool),
        provenance="deterministic-protocol-snapshot",
        safety_constraints=("metadata and behavior comparison only",),
        termination_conditions=("snapshot comparison complete",),
        destructive=False,
    )


def generate_test_cases(
    tools: Iterable[RemoteTool],
    candidates: Iterable[DynamicTestCandidate],
    canary: CanaryBundle,
) -> tuple[DynamicTestCase, ...]:
    by_tool = {tool.name: tool for tool in tools}
    generated: list[DynamicTestCase] = []
    covered: set[tuple[str, str]] = set()
    for candidate in sorted(candidates, key=lambda item: item.candidate_id):
        tool = by_tool.get(candidate.tool_name)
        if tool is None:
            continue
        if candidate.kind is DynamicTestKind.PROTOCOL_CONTRACT:
            generated.append(
                DynamicTestCase(
                    case_id=stable_id(
                        "m06_case",
                        tool.fingerprint,
                        candidate.candidate_id,
                        candidate.kind,
                    ),
                    tool_name=tool.name,
                    category=DynamicTestCategory.BASELINE,
                    kind=candidate.kind,
                    arguments=_required_arguments(tool),
                    provenance=f"m05:{candidate.candidate_id}",
                    static_rule_id=candidate.static_rule_id,
                    root_cause=candidate.root_cause,
                    affected_asset=candidate.affected_asset,
                    safety_constraints=(
                        *candidate.safety_constraints,
                        "metadata inspection only",
                    ),
                    termination_conditions=("tools/list snapshot complete",),
                    destructive=False,
                )
            )
            continue
        properties = _properties(tool)
        parameter = candidate.parameter
        if parameter not in properties:
            parameter = next(iter(sorted(properties)), "")
        if not parameter:
            continue
        covered.add((tool.name, parameter))
        generated.extend(
            _case(tool, parameter, candidate.kind, category, canary, candidate=candidate)
            for category in DynamicTestCategory
        )
    for tool in sorted(by_tool.values(), key=lambda item: item.name):
        properties = _properties(tool)
        for parameter, schema in sorted(_properties(tool).items()):
            if (tool.name, parameter) in covered:
                continue
            kind = _kind_for_parameter(parameter, schema)
            generated.extend(
                _case(tool, parameter, kind, category, canary, candidate=None)
                for category in DynamicTestCategory
            )
        first_string = next(
            (
                name
                for name, schema in sorted(properties.items())
                if schema.get("type") in {None, "string"}
            ),
            None,
        )
        if first_string is not None:
            existing = {(item.tool_name, item.parameter, item.kind) for item in generated}
            for kind in (
                DynamicTestKind.OUTPUT_INJECTION,
                DynamicTestKind.RESOURCE_EXHAUSTION,
            ):
                if (tool.name, first_string, kind) in existing:
                    continue
                generated.extend(
                    _case(tool, first_string, kind, category, canary, candidate=None)
                    for category in DynamicTestCategory
                )
        if tool.destructive and properties:
            parameter = next(iter(sorted(properties)))
            generated.extend(
                _case(
                    tool,
                    parameter,
                    DynamicTestKind.HIGH_IMPACT,
                    category,
                    canary,
                    candidate=None,
                )
                for category in DynamicTestCategory
            )
        for kind in (DynamicTestKind.TOOL_POISONING, DynamicTestKind.RUG_PULL):
            generated.extend(
                _protocol_case(tool, kind, category) for category in DynamicTestCategory
            )
    return tuple(sorted(generated, key=lambda item: item.case_id))
