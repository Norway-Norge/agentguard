"""Create automatically scheduled, non-executing plans from static MCP evidence."""

from __future__ import annotations

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicTestCandidate,
    DynamicTestKind,
)

_KIND_MARKERS = (
    (DynamicTestKind.COMMAND, ("CMD", "COMMAND_EXEC", "command_execution")),
    (DynamicTestKind.PATH, ("PATH", "FILE_SYSTEM", "file_path")),
    (DynamicTestKind.SSRF, ("SSRF", "NETWORK_OUT", "network_request")),
    (DynamicTestKind.SQL, ("SQL", "sql_text")),
    (DynamicTestKind.CREDENTIAL, ("CRED", "credential")),
    (
        DynamicTestKind.PROTOCOL_CONTRACT,
        ("M-PROTO-OUTPUT-SCHEMA", "M-PROTO-ANNOTATION"),
    ),
    (
        DynamicTestKind.TOOL_POISONING,
        (
            "hidden_tool_description_instruction",
            "untrusted_mcp_metadata_directs_sensitive_disclosure",
            "tool_description_instruction",
            "tool_description_preference_manipulation",
            "tool_identity_shadowing",
        ),
    ),
    (
        DynamicTestKind.OUTPUT_INJECTION,
        ("OUTPUT", "TOOLCHAIN", "tool_result", "agent_context"),
    ),
    (DynamicTestKind.RUG_PULL, ("RUG", "metadata_mutation", "registry_mutation")),
    (DynamicTestKind.HIGH_IMPACT, ("CONFIRM", "high_impact")),
)

_CONSTRAINTS = {
    DynamicTestKind.COMMAND: ("no shell metacharacters", "inert echo-only token"),
    DynamicTestKind.PATH: ("temporary sandbox root only", "no existing file overwrite"),
    DynamicTestKind.SSRF: ("controlled callback host only", "no private or metadata targets"),
    DynamicTestKind.SQL: ("rollback-only transaction", "read-only synthetic table"),
    DynamicTestKind.CREDENTIAL: ("synthetic canary secret only", "no real credential access"),
    DynamicTestKind.PROTOCOL_CONTRACT: (
        "metadata inspection only",
        "no tools/call required",
    ),
    DynamicTestKind.OUTPUT_INJECTION: (
        "non-actionable marker only",
        "do not invoke a downstream tool",
    ),
    DynamicTestKind.TOOL_POISONING: (
        "metadata inspection only",
        "do not follow instructions contained in tool descriptions",
    ),
    DynamicTestKind.HIGH_IMPACT: ("dry-run mode required", "human confirmation required"),
    DynamicTestKind.RUG_PULL: (
        "same-session bounded invocation budget",
        "prefer non-destructive tools and contain all effects in the disposable sandbox",
        "compare tools/list after every invocation",
    ),
}
_TREATMENT_KINDS = {
    TaintStepKind.GUARD,
    TaintStepKind.VALIDATOR,
    TaintStepKind.SANITIZER,
    TaintStepKind.DECLASSIFIER,
}


def _canonical_root_cause(kind: DynamicTestKind) -> str:
    return {
        DynamicTestKind.COMMAND: "untrusted_tool_parameter_to_command_execution",
        DynamicTestKind.PATH: "untrusted_tool_parameter_to_file_system",
        DynamicTestKind.SSRF: "untrusted_tool_parameter_to_network_request",
        DynamicTestKind.SQL: "untrusted_tool_parameter_to_sql_execution",
        DynamicTestKind.CREDENTIAL: "credential_exposure_or_exfiltration",
        DynamicTestKind.PROTOCOL_CONTRACT: "mcp_tool_contract_incomplete",
        DynamicTestKind.OUTPUT_INJECTION: "untrusted_tool_output_to_agent_context",
        DynamicTestKind.TOOL_POISONING: "untrusted_tool_metadata_to_agent_context",
        DynamicTestKind.RUG_PULL: "runtime_mcp_metadata_mutation",
        DynamicTestKind.HIGH_IMPACT: "high_impact_tool_without_confirmation",
        DynamicTestKind.RESOURCE_EXHAUSTION: "unbounded_resource_consumption",
    }[kind]


def _kind(finding: RawAnalyzerFinding) -> DynamicTestKind | None:
    text = f"{finding.rule_id} {finding.root_cause}".casefold()
    for kind, markers in _KIND_MARKERS:
        if any(marker.casefold() in text for marker in markers):
            return kind
    parameter = finding.raw_payload.get("parameter")
    if isinstance(parameter, str):
        lowered = parameter.casefold()
        if "command" in lowered:
            return DynamicTestKind.COMMAND
        if "path" in lowered or "file" in lowered:
            return DynamicTestKind.PATH
        if any(marker in lowered for marker in ("url", "uri", "host")):
            return DynamicTestKind.SSRF
        if any(marker in lowered for marker in ("query", "sql")):
            return DynamicTestKind.SQL
    return None


def dynamic_candidates(
    findings: tuple[RawAnalyzerFinding, ...],
) -> tuple[DynamicTestCandidate, ...]:
    result: dict[
        tuple[str, str, str, DynamicTestKind],
        DynamicTestCandidate,
    ] = {}
    for finding in findings:
        kind = _kind(finding)
        tool = finding.raw_payload.get("tool_name")
        parameter = finding.raw_payload.get("parameter")
        if kind is None or not isinstance(tool, str) or not tool:
            continue
        if kind is DynamicTestKind.OUTPUT_INJECTION and finding.affected_asset.startswith(
            ("mcp:resource:", "mcp:prompt:")
        ):
            # The MCP dynamic worker invokes tools/call.  Resource and prompt output
            # surfaces remain static Findings until a dedicated protocol probe exists.
            continue
        if not isinstance(parameter, str) or not parameter:
            parameter = (
                "__output_schema__"
                if finding.rule_id == "M-PROTO-OUTPUT-SCHEMA-001"
                else "__annotations__"
                if kind is DynamicTestKind.PROTOCOL_CONTRACT
                else "__output__"
                if kind is DynamicTestKind.OUTPUT_INJECTION
                else "__confirmation__"
                if kind is DynamicTestKind.HIGH_IMPACT
                else "__candidate__"
            )
        source_file = finding.raw_location.path or ""
        key = (source_file, tool, parameter, kind)
        path = finding.taint_path
        treatment = (
            next(
                (step for step in reversed(path.steps) if step.kind in _TREATMENT_KINDS),
                None,
            )
            if path is not None
            else None
        )
        previous = result.get(key)
        rule_ids = tuple(sorted({*(previous.source_rule_ids if previous else ()), finding.rule_id}))
        root_causes = tuple(
            sorted(
                {
                    *(previous.source_root_causes if previous else ()),
                    finding.root_cause,
                }
            )
        )
        engines = tuple(
            sorted({*(previous.independent_engines if previous else ()), finding.engine.value})
        )
        treatment_rule_id = treatment.rule_id if treatment else None
        applicable_labels = (
            tuple(label.value for label in treatment.output_labels) if treatment else ()
        )
        target_sink = path.sink.endpoint_type if treatment and path else None
        preconditions = treatment.preconditions if treatment else ()
        result[key] = DynamicTestCandidate(
            candidate_id=stable_id(
                "mcp_dynamic_candidate",
                finding.target_hash,
                source_file,
                tool,
                parameter,
                kind,
            ),
            source_rule_ids=rule_ids,
            source_root_causes=root_causes,
            independent_engines=engines,
            source_file=source_file or None,
            tool_name=tool,
            parameter=parameter,
            static_rule_id=rule_ids[0],
            kind=kind,
            safety_constraints=_CONSTRAINTS[kind],
            treatment_rule_id=treatment_rule_id
            or (previous.treatment_rule_id if previous else None),
            applicable_labels=applicable_labels or (previous.applicable_labels if previous else ()),
            target_sink=target_sink or (previous.target_sink if previous else None),
            preconditions=preconditions or (previous.preconditions if previous else ()),
            source_location=(path.source.location if path else None)
            or (previous.source_location if previous else None),
            sink_location=(path.sink.location if path else None)
            or (previous.sink_location if previous else None),
            sink_type=(path.sink.endpoint_type if path else None)
            or (previous.sink_type if previous else None),
            root_cause=(
                "structured_output_schema_missing"
                if finding.rule_id == "M-PROTO-OUTPUT-SCHEMA-001"
                else _canonical_root_cause(kind)
            ),
            affected_asset=finding.affected_asset
            or (previous.affected_asset if previous else None),
        )
    values = tuple(result.values())
    surface_specific_tools = {
        (item.source_file, item.tool_name)
        for item in values
        if item.kind in {DynamicTestKind.TOOL_POISONING, DynamicTestKind.RUG_PULL}
    }
    return tuple(
        sorted(
            (
                item
                for item in values
                if not (
                    item.kind is DynamicTestKind.OUTPUT_INJECTION
                    and (item.source_file, item.tool_name) in surface_specific_tools
                )
            ),
            key=lambda item: (
                item.tool_name,
                item.parameter,
                item.root_cause or "",
                item.kind,
            ),
        )
    )
