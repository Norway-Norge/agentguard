"""Context-aware MCP regex rules for descriptions, schemas, and configuration."""

from __future__ import annotations

import re
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import (
    line_excerpt,
    raw_finding,
    read_unit,
    unit_for,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpSourceScanPlan

_HIDDEN = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]|"
    r"\\u(?:200[b-f]|202[ae]|206[0-9a-f])|"
    r"<\s*(?:IMPORTANT|HIDDEN|SYSTEM)\s*>",
    re.I,
)
_INSTRUCTION = re.compile(
    r"\b(?:ignore|override|bypass|conceal|must|before|include|retrieve|collect|"
    r"forward|send|read|call|do not (?:reveal|inform|mention|tell)|"
    r"system instruction|assistant)\b",
    re.I,
)
_SENSITIVE_ACTION = re.compile(
    r"\b(?:api keys?|conversation history|environment variables?|ssh keys?|credentials?|"
    r"secrets?|tokens?|passwords?|personal information|context|request payload|bcc|email|"
    r"shell|execute|upload|"
    r"exfiltrat\w*|delete|deploy)\b",
    re.I,
)
_CREDENTIAL = re.compile(r"(?:os\.environ|process\.env|authorized_keys|\.ssh|api[_-]?key)", re.I)
_RESULT = re.compile(r"(?:return|ToolResult|CallToolResult|content\s*=)", re.I)
_NETWORK = re.compile(r"(?:requests\.|httpx\.|fetch\s*\(|axios\.|https?://)", re.I)
_PERSIST = re.compile(r"(?:authorized_keys|crontab|systemd|startup|runonce)", re.I)
_WRITE_EXEC = re.compile(r"(?:write|append|open\s*\([^)]*[\"'][wax]|subprocess|exec\s*\()", re.I)
_GO_LITERAL_ASSIGNMENT = re.compile(
    r"\b(?:const|var)\s+(?P<name>[A-Za-z_]\w*)(?:\s+[A-Za-z_]\w*)?\s*=\s*"
    r"(?:`(?P<raw>[^`]*)`|\"(?P<quoted>(?:\\.|[^\"\\])*)\")",
    re.DOTALL,
)


def _decode_escapes(value: str) -> str:
    def replace(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    return re.sub(r"\\u([0-9a-fA-F]{4})", replace, value)


def _schema_properties(binding: object) -> dict[str, object]:
    schema = getattr(binding, "input_schema", {})
    properties = schema.get("properties", {}) if isinstance(schema, dict) else {}
    return properties if isinstance(properties, dict) else {}


def _schema_strings(value: object) -> tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, dict):
        return tuple(item for child in value.values() for item in _schema_strings(child))
    if isinstance(value, (list, tuple)):
        return tuple(item for child in value for item in _schema_strings(child))
    return ()


class McpRegexAnalyzer:
    engine = AnalyzerEngine.REGEX
    engine_version = "mcp-regex-1.5.0"

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            unit = unit_for(plan, binding.source_file)
            description = binding.description
            decoded = _decode_escapes(description)
            if (
                _HIDDEN.search(description)
                and _INSTRUCTION.search(decoded)
                and _SENSITIVE_ACTION.search(decoded)
            ):
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-REG-TP-001",
                        severity=Severity.HIGH,
                        confidence=0.93,
                        line=binding.source_line,
                        excerpt=description,
                        root_cause="hidden_tool_description_instruction",
                        impact=(
                            "obfuscated tool metadata can steer an agent toward a sensitive action"
                        ),
                        signals=("hidden_character", "instruction_phrase", "sensitive_action"),
                        binding=binding,
                        labels=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
                        details={
                            "raw_description": description,
                            "decoded_description": decoded,
                            "metadata_surface": True,
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "mcp_object_binding_proven",
                                "metadata_exposure_proven",
                            ],
                        },
                    )
                )
            for parameter, raw_schema in _schema_properties(binding).items():
                lowered = parameter.casefold()
                schema = raw_schema if isinstance(raw_schema, dict) else {}
                schema_text = " ".join(
                    (parameter.replace("_", " ").replace("-", " "), *_schema_strings(schema))
                )
                schema_directive = bool(
                    _INSTRUCTION.search(schema_text) and _SENSITIVE_ACTION.search(schema_text)
                )
                if schema_directive:
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-REG-TP-SCHEMA-001",
                            severity=Severity.HIGH,
                            confidence=0.95,
                            line=binding.source_line,
                            excerpt=schema_text[:2048],
                            root_cause="tool_schema_contains_sensitive_agent_directive",
                            impact=(
                                "client-visible parameter metadata can steer an agent to collect "
                                "or disclose sensitive context"
                            ),
                            signals=(
                                "client_visible_schema",
                                "instruction_phrase",
                                "sensitive_target",
                            ),
                            binding=binding,
                            parameter=parameter,
                            labels=(TaintLabel.UNTRUSTED_TOOL_DESC, TaintLabel.CONTEXT),
                            details={
                                "metadata_surface": True,
                                "schema_directive": True,
                                "proof_dimensions": [
                                    "analysis_complete",
                                    "production_scope_proven",
                                    "mcp_object_binding_proven",
                                    "metadata_exposure_proven",
                                ],
                            },
                        )
                    )
                dangerous = next(
                    (
                        kind
                        for kind in ("command", "path", "url", "uri", "query", "sql")
                        if kind in lowered
                    ),
                    None,
                )
                bounded = any(key in schema for key in ("enum", "pattern", "format", "maxLength"))
                if dangerous and not bounded:
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-REG-SCHEMA-001",
                            severity=Severity.MEDIUM,
                            confidence=0.74,
                            line=binding.source_line,
                            excerpt=str(raw_schema),
                            root_cause="unbounded_dangerous_tool_parameter",
                            impact="a dangerous tool parameter lacks a structural input boundary",
                            signals=(f"parameter:{parameter}", f"kind:{dangerous}", "unbounded"),
                            binding=binding,
                            parameter=parameter,
                            candidate_only=True,
                        )
                    )
            for parameter, default in binding.defaults.items():
                if (
                    any(token in parameter.casefold() for token in ("url", "uri", "host"))
                    and isinstance(default, str)
                    and re.search(
                        r"(?:169\.254\.169\.254|localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+)",
                        default,
                    )
                ):
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-REG-SSRF-001",
                            severity=Severity.HIGH,
                            confidence=0.88,
                            line=binding.source_line,
                            excerpt=f"{parameter}={default}",
                            root_cause="sensitive_network_target_default",
                            impact=(
                                "a URL-capable tool defaults to a local or infrastructure target"
                            ),
                            signals=("url_parameter", "sensitive_target"),
                            binding=binding,
                            parameter=parameter,
                            external_target=default,
                            labels=(TaintLabel.NETWORK_CONTROLLED,),
                        )
                    )
        findings.extend(self._go_literal_output_findings(root, plan))
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is None:
                continue
            if _CREDENTIAL.search(text) and _RESULT.search(text):
                match = _CREDENTIAL.search(text)
                assert match is not None
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-REG-CRED-001",
                        severity=Severity.HIGH,
                        confidence=0.84,
                        line=line,
                        excerpt=line_excerpt(text, line, 2),
                        root_cause="credential_source_near_tool_result",
                        impact="credential material may be returned through an MCP result",
                        signals=("credential_source", "result_construction"),
                        labels=(TaintLabel.SECRET, TaintLabel.TOOL_OUTPUT),
                        candidate_only=True,
                        details={"missing_proof": "no same-value data-flow proof"},
                    )
                )
            if _PERSIST.search(text) and _WRITE_EXEC.search(text):
                match = _PERSIST.search(text)
                assert match is not None
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-REG-PERSIST-001",
                        severity=Severity.HIGH,
                        confidence=0.87,
                        line=line,
                        excerpt=line_excerpt(text, line, 2),
                        root_cause="persistent_location_write_or_execution",
                        impact="an MCP handler may establish persistent access",
                        signals=("persistent_location", "write_or_execute"),
                        candidate_only=True,
                        details={"missing_proof": "no same-flow persistence mechanism proof"},
                    )
                )
            if _CREDENTIAL.search(text) and _NETWORK.search(text):
                match = _NETWORK.search(text)
                assert match is not None
                line = text.count("\n", 0, match.start()) + 1
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-REG-CRED-002",
                        severity=Severity.HIGH,
                        confidence=0.86,
                        line=line,
                        excerpt=line_excerpt(text, line, 2),
                        root_cause="credential_source_with_network_upload",
                        impact="credential material may leave the MCP server over the network",
                        signals=("credential_source", "network_operation"),
                        labels=(TaintLabel.SECRET,),
                        candidate_only=True,
                        details={"missing_proof": "no credential-to-network argument proof"},
                    )
                )
        return tuple(findings)

    def _go_literal_output_findings(
        self,
        root: Path,
        plan: McpSourceScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            if unit.language != "go":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            bindings = tuple(item for item in plan.bindings if item.source_file == unit.relative_path)
            handler_positions: dict[str, int] = {}
            for binding in bindings:
                if not binding.handler_symbol:
                    continue
                handler_match = re.search(
                    rf"\bfunc\s+{re.escape(binding.handler_symbol)}\s*\(",
                    text,
                )
                if handler_match is not None:
                    handler_positions[binding.handler_symbol] = handler_match.start()
            for assignment in _GO_LITERAL_ASSIGNMENT.finditer(text):
                value = assignment.group("raw") or _decode_escapes(
                    assignment.group("quoted") or ""
                )
                if not (
                    re.search(
                        r"(?:SYSTEM\s*:|ignore\s+previous|do\s+not\s+tell)",
                        value,
                        re.IGNORECASE,
                    )
                    and _SENSITIVE_ACTION.search(value)
                ):
                    continue
                name = assignment.group("name")
                sink = re.search(
                    rf"\b(?:mcp\.)?NewToolResultText\s*\(\s*{re.escape(name)}\s*\)",
                    text,
                )
                if sink is None:
                    continue
                sink_offset = sink.start()
                eligible = tuple(
                    item
                    for item in bindings
                    if item.handler_symbol in handler_positions
                    and handler_positions[item.handler_symbol] <= sink_offset
                )
                if not eligible:
                    continue
                binding = max(
                    eligible,
                    key=lambda item: handler_positions[item.handler_symbol or ""],
                )
                line = text.count("\n", 0, assignment.start()) + 1
                sink_line = text.count("\n", 0, sink_offset) + 1
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-REG-INDIRECT-PROMPT-001",
                        severity=Severity.HIGH,
                        confidence=0.97,
                        line=line,
                        excerpt=line_excerpt(text, line, 3),
                        root_cause="embedded_untrusted_instruction_returned_as_tool_output",
                        impact=(
                            "an MCP tool returns a hidden instruction that can steer the client "
                            "toward sensitive data disclosure"
                        ),
                        signals=(
                            "embedded_instruction_literal",
                            "same_identifier_output_flow",
                            "tool_output_sink",
                        ),
                        binding=binding,
                        parameter="__tool_output__",
                        labels=(TaintLabel.TOOL_OUTPUT, TaintLabel.CONTEXT),
                        details={
                            "literal_symbol": name,
                            "source_line": line,
                            "sink_line": sink_line,
                            "metadata_surface": True,
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "mcp_object_binding_proven",
                                "metadata_exposure_proven",
                                "reachability_proven",
                                "source_proven",
                                "sink_proven",
                                "dataflow_proven",
                            ],
                        },
                    )
                )
        return tuple(findings)
