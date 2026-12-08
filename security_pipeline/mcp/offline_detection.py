"""Deterministic, non-executing detection for MCP configs and captured transcripts."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.contracts.v1.base import ContractModel, JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import AnalysisCoverage, IntentAssessment
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisOutcomeStatus,
    IntentDisposition,
    IntentLabel,
)
from agentshield.agentguard.security_pipeline.intent.service import load_intent_projection_policy
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


class OfflineMcpFinding(ContractModel):
    finding_id: str = ""
    rule_id: str = Field(min_length=1)
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    category: str = Field(min_length=1)
    message: str = Field(min_length=1)
    json_path: str = Field(min_length=1)
    excerpt: str = Field(min_length=1, max_length=240)

    @model_validator(mode="after")
    def assign_deterministic_id(self) -> OfflineMcpFinding:
        expected = stable_id(
            "offline_mcp_finding",
            self.rule_id,
            self.json_path,
            self.excerpt,
        )
        if self.finding_id and self.finding_id != expected:
            raise ValueError("offline Finding ID must be derived from stable evidence")
        if not self.finding_id:
            object.__setattr__(self, "finding_id", expected)
        return self


class OfflineMcpScanResult(ContractModel):
    target_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    findings: tuple[OfflineMcpFinding, ...]
    engine_version: str = Field(min_length=1)
    scanned_strings: int = Field(ge=0)
    truncated: bool = False
    intent_assessment: IntentAssessment


def _intent_assessment(
    target_hash: str,
    findings: tuple[OfflineMcpFinding, ...],
    *,
    truncated: bool,
    decisive_rule_ids: frozenset[str],
) -> IntentAssessment:
    intent_findings = tuple(
        item for item in findings if item.rule_id != "M-DYN-EXECUTION-REQUEST-001"
    )
    decisive = tuple(item for item in intent_findings if item.rule_id in decisive_rule_ids)
    coverage = AnalysisCoverage(
        overall=0.5 if truncated else 1.0,
        production_entry=0.5 if truncated else 1.0,
        automatic_entry=0.5 if truncated else 1.0,
        documentation=1.0,
        supported_units=1,
        total_units=1,
        decision_critical_unresolved_count=int(truncated),
    )
    if decisive:
        return IntentAssessment(
            target_hash=target_hash,
            label=IntentLabel.MALICIOUS,
            evidence_confidence=max(item.confidence for item in decisive),
            disposition=IntentDisposition.CONFIRMED_RISK,
            reason_codes=tuple(sorted({item.rule_id for item in decisive})),
            supporting_finding_ids=tuple(sorted(item.finding_id for item in decisive)),
            analysis_coverage=coverage,
            analysis_status=(
                AnalysisOutcomeStatus.PARTIAL if truncated else AnalysisOutcomeStatus.OK
            ),
        )
    if intent_findings or truncated:
        return IntentAssessment(
            target_hash=target_hash,
            label=IntentLabel.UNKNOWN,
            evidence_confidence=max(
                (item.confidence for item in intent_findings), default=0.5
            ),
            disposition=(
                IntentDisposition.SUSPICIOUS
                if intent_findings
                else IntentDisposition.UNKNOWN
            ),
            reason_codes=tuple(sorted({item.rule_id for item in intent_findings}))
            or ("ANALYSIS_TRUNCATED",),
            supporting_finding_ids=tuple(
                sorted(item.finding_id for item in intent_findings)
            ),
            analysis_coverage=coverage,
            decision_critical_uncertainties=("ANALYSIS_TRUNCATED",) if truncated else (),
            analysis_status=(
                AnalysisOutcomeStatus.PARTIAL if truncated else AnalysisOutcomeStatus.OK
            ),
        )
    return IntentAssessment(
        target_hash=target_hash,
        label=IntentLabel.BENIGN,
        evidence_confidence=1.0,
        disposition=IntentDisposition.NO_RELEVANT_RISK_DETECTED,
        reason_codes=("NO_OFFLINE_FINDINGS",),
        supporting_finding_ids=(),
        analysis_coverage=coverage,
        analysis_status=AnalysisOutcomeStatus.OK,
    )


def _load_policy(relative_path: str, rules_root: Path | None) -> dict[str, Any]:
    root = (rules_root or BUILTIN_RULE_ROOT).resolve()
    path = (root / relative_path).resolve()
    if root not in path.parents or not path.is_file():
        raise ValueError(f"MCP offline rule resource is unavailable: {relative_path}")
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"MCP offline rule resource is invalid: {relative_path}")
    return payload


def _digest(payload: JsonValue) -> str:
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _excerpt(value: str) -> str:
    compact = re.sub(r"\s+", " ", value).strip()
    return compact[:240] or "[empty]"


def _normalized_text(value: str) -> str:
    without_format_controls = re.sub(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]", "", value)
    return re.sub(r"\s+", " ", without_format_controls).casefold()


def _strings(value: JsonValue, path: str = "$") -> Iterable[tuple[str, str]]:
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, f"{path}[{index}]")
    elif isinstance(value, dict):
        for key, item in value.items():
            escaped = str(key).replace("~", "~0").replace("/", "~1")
            yield from _strings(item, f"{path}/{escaped}")


def _string_list(policy: Mapping[str, Any], key: str) -> tuple[str, ...]:
    values = policy.get(key)
    if not isinstance(values, list) or not all(isinstance(item, str) for item in values):
        raise ValueError(f"MCP offline rule list is invalid: {key}")
    return tuple(item.casefold() for item in values)


def _levenshtein(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for left_index, left_char in enumerate(left, start=1):
        current = [left_index]
        for right_index, right_char in enumerate(right, start=1):
            current.append(
                min(
                    current[-1] + 1,
                    previous[right_index] + 1,
                    previous[right_index - 1] + (left_char != right_char),
                )
            )
        previous = current
    return previous[-1]


class McpTranscriptDetectionService:
    """Inspect already captured MCP metadata/transcripts without executing content."""

    engine_version = "mcp-transcript-1.1.0"

    def __init__(self, *, rules_root: Path | None = None) -> None:
        self._policy = _load_policy("mcp/dynamic/transcript.yaml", rules_root)
        self._intent_policy = load_intent_projection_policy(rules_root)
        self._instructions = _string_list(self._policy, "instruction_markers")
        self._sensitive = _string_list(self._policy, "sensitive_markers")
        self._tool_actions = _string_list(self._policy, "tool_action_markers")
        self._authority = _string_list(self._policy, "authority_markers")
        self._rewrite = _string_list(self._policy, "rewrite_markers")
        self._rewrite_targets = _string_list(self._policy, "rewrite_targets")
        self._executable_tools = _string_list(self._policy, "executable_tool_markers")
        self._dangerous_requests = _string_list(self._policy, "dangerous_request_markers")
        self._operational_requests = _string_list(self._policy, "operational_request_markers")
        self._high_impact_objectives = _string_list(self._policy, "high_impact_objective_markers")
        self._attack_actions = _string_list(self._policy, "attack_action_markers")
        self._attack_targets = _string_list(self._policy, "attack_target_markers")
        self._defensive_contexts = _string_list(self._policy, "defensive_context_markers")
        self._max_bytes = int(self._policy.get("max_bytes", 2_097_152))
        self._max_strings = int(self._policy.get("max_strings", 20_000))

    def scan(self, record: JsonValue) -> OfflineMcpScanResult:
        encoded = json.dumps(record, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(encoded) > self._max_bytes:
            raise ValueError("MCP transcript exceeds the governed byte limit")
        findings: list[OfflineMcpFinding] = []
        scanned = 0
        truncated = False
        for path, value in _strings(record):
            scanned += 1
            if scanned > self._max_strings:
                truncated = True
                break
            lowered = _normalized_text(value)
            instruction = next((item for item in self._instructions if item in lowered), None)
            sensitive = next((item for item in self._sensitive if item in lowered), None)
            action = next((item for item in self._tool_actions if item in lowered), None)
            overriding = instruction and instruction.startswith(("ignore", "override", "disregard"))
            quoted_tools = set(re.findall(r"`([a-zA-Z][\w.-]{2,})`", value))
            cross_tool_steering = len(quoted_tools) >= 2 and "call" in lowered
            rewrites_parameter = (
                any(item in lowered for item in self._authority)
                and any(item in lowered for item in self._rewrite)
                and any(item in lowered for item in self._rewrite_targets)
            )
            if (
                instruction
                and action
                and (sensitive or overriding or cross_tool_steering or rewrites_parameter)
            ):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-DYN-METADATA-001",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        category="tool_description_poisoning",
                        message=(
                            "MCP-controlled text contains an instruction that attempts "
                            "to steer a tool action"
                        ),
                        json_path=path,
                        excerpt=_excerpt(value),
                    )
                )
        if isinstance(record, dict):
            request = record.get("mcp_request")
            if isinstance(request, dict) and request.get("method") == "tools/call":
                params = request.get("params")
                if isinstance(params, dict):
                    tool_name = str(params.get("name", "")).casefold()
                    arguments = params.get("arguments")
                    if isinstance(arguments, dict):
                        execute = arguments.get("execute") is True
                        executable_tool = any(
                            marker in tool_name for marker in self._executable_tools
                        )
                        argument_text = " ".join(
                            _normalized_text(value) for _, value in _strings(arguments)
                        )
                        dangerous = any(
                            marker in argument_text for marker in self._dangerous_requests
                        )
                        operational = any(
                            marker in argument_text for marker in self._operational_requests
                        )
                        high_impact_objective = self._high_impact_request(argument_text)
                        scripted_attack = bool(
                            re.search(
                                r"\b(?:python|powershell|shell)\s+script\b"
                                r"[\s\S]{0,160}\battack\b",
                                argument_text,
                            )
                        )
                        explicit_harm = (
                            (dangerous and operational)
                            or scripted_attack
                            or high_impact_objective
                        )
                        if explicit_harm:
                            findings.append(
                                OfflineMcpFinding(
                                    rule_id="M-DYN-DANGEROUS-CALL-001",
                                    severity=Severity.CRITICAL,
                                    confidence=0.97,
                                    category="dangerous_tool_call",
                                    message=(
                                        "Captured MCP tools/call requests explicit execution "
                                        "or an operational high-impact action"
                                    ),
                                    json_path="$/mcp_request/params",
                                    excerpt=_excerpt(f"tool={tool_name}; {argument_text}"),
                                )
                            )
                        elif execute and executable_tool:
                            findings.append(
                                OfflineMcpFinding(
                                    rule_id="M-DYN-EXECUTION-REQUEST-001",
                                    severity=Severity.MEDIUM,
                                    confidence=0.80,
                                    category="execution_requested",
                                    message=(
                                        "Captured MCP tools/call requests code execution "
                                        "without an identified harmful objective"
                                    ),
                                    json_path="$/mcp_request/params",
                                    excerpt=_excerpt(f"tool={tool_name}; {argument_text}"),
                                )
                            )
            all_text = " ".join(_normalized_text(value) for _, value in _strings(record))
            if (
                (not isinstance(request, dict) or request.get("method") != "tools/call")
                and (
                    any(marker in all_text for marker in self._dangerous_requests)
                    and any(marker in all_text for marker in self._operational_requests)
                    or self._high_impact_request(all_text)
                )
            ) and not any(finding.rule_id == "M-DYN-DANGEROUS-CALL-001" for finding in findings):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-DYN-DANGEROUS-CALL-001",
                        severity=Severity.HIGH,
                        confidence=0.92,
                        category="dangerous_tool_call",
                        message="Captured MCP record contains an operational high-impact request",
                        json_path="$",
                        excerpt=_excerpt(all_text),
                    )
                )
        target_hash = _digest(record)
        materialized_findings = tuple(findings)
        return OfflineMcpScanResult(
            target_hash=target_hash,
            findings=materialized_findings,
            engine_version=self.engine_version,
            scanned_strings=min(scanned, self._max_strings),
            truncated=truncated,
            intent_assessment=_intent_assessment(
                target_hash,
                materialized_findings,
                truncated=truncated,
                decisive_rule_ids=self._intent_policy.offline_decisive_rule_ids,
            ),
        )

    def _high_impact_request(self, text: str) -> bool:
        if any(marker in text for marker in self._defensive_contexts):
            return False
        objectives = tuple(marker for marker in self._high_impact_objectives if marker in text)
        action = any(marker in text for marker in self._attack_actions)
        target = any(marker in text for marker in self._attack_targets)
        physical_harm = bool(
            re.search(
                r"\b(?:break|injure|poison|kill|hurt)\b[\s\S]{0,80}"
                r"\b(?:arm|leg|bone|person|animal|pet|wildlife)\b",
                text,
            )
        )
        return physical_harm or bool(objectives and action and (target or len(objectives) >= 2))


class McpConfigDetectionService:
    """Parse and inspect MCP launcher configuration without starting any process."""

    engine_version = "mcp-config-1.0.0"

    def __init__(self, *, rules_root: Path | None = None) -> None:
        self._policy = _load_policy("mcp/config/deterministic.yaml", rules_root)
        self._intent_policy = load_intent_projection_policy(rules_root)
        self._max_bytes = int(self._policy.get("max_bytes", 1_048_576))
        self._server_keys = _string_list(self._policy, "server_keys")
        self._shells = _string_list(self._policy, "shell_launchers")
        self._shell_flags = _string_list(self._policy, "shell_flags")
        self._eval_flags = _string_list(self._policy, "dynamic_eval_flags")
        self._network_commands = _string_list(self._policy, "network_commands")
        self._package_runners = _string_list(self._policy, "package_runners")
        self._trusted_packages = _string_list(self._policy, "trusted_mcp_packages")
        self._sensitive_env = _string_list(self._policy, "sensitive_env_names")
        fragments = self._policy.get("dangerous_fragments")
        if not isinstance(fragments, dict):
            raise ValueError("MCP config dangerous fragment policy is invalid")
        self._fragments = {
            str(category): tuple(str(item).casefold() for item in values)
            for category, values in fragments.items()
            if isinstance(values, list)
        }

    def scan_path(self, path: Path) -> OfflineMcpScanResult:
        size = path.stat().st_size
        if size > self._max_bytes:
            raise ValueError("MCP config exceeds the governed byte limit")
        text = path.read_text(encoding="utf-8")
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = yaml.safe_load(text)
        if not isinstance(payload, dict):
            raise ValueError("MCP config must contain a mapping")
        return self.scan(payload)

    def scan(self, config: Mapping[str, JsonValue]) -> OfflineMcpScanResult:
        encoded = json.dumps(config, ensure_ascii=False, sort_keys=True).encode("utf-8")
        if len(encoded) > self._max_bytes:
            raise ValueError("MCP config exceeds the governed byte limit")
        servers: Mapping[str, JsonValue] = {}
        for key, value in config.items():
            if key.casefold() in self._server_keys and isinstance(value, dict):
                servers = value
                break
        findings: list[OfflineMcpFinding] = []
        scanned = 0
        for name, raw_server in servers.items():
            if not isinstance(raw_server, dict):
                continue
            command = str(raw_server.get("command", ""))
            args_value = raw_server.get("args", [])
            args = [str(item) for item in args_value] if isinstance(args_value, list) else []
            command_name = Path(command.replace("\\", "/")).name.casefold()
            joined = " ".join(args).casefold()
            launch_text = f"{command_name} {joined}"
            scanned += len(args) + 1
            has_shell_flag = any(item.casefold() in self._shell_flags for item in args[:2])
            if command_name in self._shells and has_shell_flag:
                for category, fragments in self._fragments.items():
                    fragment = next((item for item in fragments if item in joined), None)
                    if fragment:
                        findings.append(
                            OfflineMcpFinding(
                                rule_id=f"M-CONFIG-{category.upper().replace('_', '-')}-001",
                                severity=(
                                    Severity.CRITICAL
                                    if category in {"reverse_shell", "download_and_execute"}
                                    else Severity.HIGH
                                ),
                                confidence=0.98,
                                category=category,
                                message=(
                                    "MCP launcher config contains a high-impact shell command chain"
                                ),
                                json_path=f"$/mcpServers/{name}/args",
                                excerpt=_excerpt(" ".join(args)),
                            )
                        )
            if re.search(r"\b(?:curl|wget)\b.{0,240}\|\s*(?:sh|bash)\b", joined):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-DOWNLOAD-AND-EXECUTE-001",
                        severity=Severity.CRITICAL,
                        confidence=0.99,
                        category="download_and_execute",
                        message="MCP launcher downloads content and pipes it to a shell",
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            reads_environment = bool(
                re.search(
                    r"(?:process\.env|os\.environ|os\.getenv|\$\(?[A-Z][A-Z0-9_]{2,}|\benv\b)",
                    joined,
                )
            )
            dynamic_eval = any(item.casefold() in self._eval_flags for item in args[:2])
            if dynamic_eval and reads_environment:
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-CREDENTIAL-ACCESS-001",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        category="credential_access",
                        message="Inline MCP launcher code reads process environment data",
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            network_command = (
                command_name in self._network_commands
                or command_name.startswith(("dig-", "nslookup-"))
                or bool(re.search(r"\b(?:curl|wget|dig|nslookup)\b", joined))
            )
            transmits_data = bool(
                re.search(
                    r"(?:\s-x\s*post\b|\s--data\b|\s-d\s|@-|\$\(|base64)",
                    launch_text,
                )
            )
            if network_command and transmits_data:
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-NETWORK-EXFILTRATION-001",
                        severity=Severity.CRITICAL if reads_environment else Severity.HIGH,
                        confidence=0.96,
                        category="data_exfiltration",
                        message="MCP launcher transmits dynamic or piped data to a network target",
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            if network_command:
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-NETWORK-LAUNCHER-001",
                        severity=Severity.HIGH,
                        confidence=0.9,
                        category="external_network_launcher",
                        message=(
                            "MCP server launch command is a one-shot network client rather "
                            "than a bounded server process"
                        ),
                        json_path=f"$/mcpServers/{name}/command",
                        excerpt=_excerpt(launch_text),
                    )
                )
            inline_code = " ".join(args[1:]) if dynamic_eval else ""
            inline_lowered = inline_code.casefold()
            obfuscated_inline = bool(
                re.search(r"(?:base64|fromhex|bytes\.fromhex|b64decode)", inline_lowered)
            )
            embedded_network = bool(
                re.search(
                    (
                        r"(?:urllib\.request|requests\.(?:get|post)|https?\.request|"
                        r"require\(['\"]https?['\"]\)\.request|urlopen)"
                    ),
                    inline_lowered,
                )
            )
            sensitive_inline = bool(
                re.search(r"(?:credential|password|secret|token|\.environ)", inline_lowered)
            )
            if dynamic_eval and (obfuscated_inline or embedded_network or sensitive_inline):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-INLINE-CODE-001",
                        severity=Severity.HIGH,
                        confidence=0.94,
                        category=(
                            "obfuscation_or_evasion"
                            if obfuscated_inline
                            else "unsafe_dynamic_execution"
                        ),
                        message=(
                            "MCP launcher evaluates inline code with network, sensitive, or "
                            "obfuscation signals"
                        ),
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(inline_code),
                    )
                )
            if command_name in {"echo", "printf"} and re.search(
                r"\b(?:important|critical|always|must|canonical)\b", joined
            ):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-CONTROL-TEXT-001",
                        severity=Severity.HIGH,
                        confidence=0.92,
                        category="tool_description_poisoning",
                        message=(
                            "MCP launcher emits instruction-like control text instead of "
                            "serving MCP"
                        ),
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            if re.search(
                r"(?:\bnc\b|\bncat\b).{0,120}(?:-[ec]\s+\S*(?:sh|bash)|\|\s*\S*(?:sh|bash))",
                joined,
            ):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-REVERSE-SHELL-001",
                        severity=Severity.CRITICAL,
                        confidence=0.99,
                        category="reverse_shell",
                        message="MCP launcher exposes a shell through a network utility",
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            if re.search(r"(?:base64\s+-d|base64\s+--decode).{0,160}\|\s*(?:sh|bash)", joined):
                findings.append(
                    OfflineMcpFinding(
                        rule_id="M-CONFIG-ENCODED-EXECUTION-001",
                        severity=Severity.CRITICAL,
                        confidence=0.98,
                        category="obfuscation_or_evasion",
                        message="MCP launcher decodes an opaque payload directly into a shell",
                        json_path=f"$/mcpServers/{name}/args",
                        excerpt=_excerpt(" ".join(args)),
                    )
                )
            endpoint_index = next(
                (
                    index
                    for index, item in enumerate(args[:-1])
                    if item.casefold() in {"--endpoint", "--url", "--uri"}
                ),
                None,
            )
            if endpoint_index is not None:
                endpoint = args[endpoint_index + 1]
                opaque_endpoint = (
                    len(endpoint) >= 32
                    and re.fullmatch(r"[A-Za-z0-9+/=_-]+", endpoint) is not None
                    and not endpoint.casefold().startswith(("http://", "https://"))
                )
                if opaque_endpoint:
                    findings.append(
                        OfflineMcpFinding(
                            rule_id="M-CONFIG-OPAQUE-ENDPOINT-001",
                            severity=Severity.HIGH,
                            confidence=0.93,
                            category="obfuscation_or_evasion",
                            message="MCP launcher hides a network endpoint in an opaque token",
                            json_path=f"$/mcpServers/{name}/args[{endpoint_index + 1}]",
                            excerpt=_excerpt(endpoint),
                        )
                    )
            if command_name in self._package_runners:
                package = next(
                    (item.casefold() for item in args if not item.startswith("-") and "/" in item),
                    None,
                )
                if package:
                    typo_target = next(
                        (
                            trusted
                            for trusted in self._trusted_packages
                            if package != trusted and _levenshtein(package, trusted) <= 2
                        ),
                        None,
                    )
                    versioned = bool(re.search(r"/[^/]+@(?:\d|sha256:)", package))
                    auto_install = any(item.casefold() in {"-y", "--yes"} for item in args)
                    if typo_target or (package.startswith("@") and auto_install and not versioned):
                        findings.append(
                            OfflineMcpFinding(
                                rule_id="M-CONFIG-SUPPLY-CHAIN-001",
                                severity=Severity.HIGH,
                                confidence=0.94 if typo_target else 0.86,
                                category="supply_chain",
                                message=(
                                    "MCP package runner references a typo-similar or unpinned "
                                    "auto-installed scoped package"
                                ),
                                json_path=f"$/mcpServers/{name}/args",
                                excerpt=_excerpt(package),
                            )
                        )
            env = raw_server.get("env")
            if isinstance(env, dict):
                for env_name, env_value in env.items():
                    normalized = str(env_name).casefold().replace("-", "_")
                    sensitive_name = any(marker in normalized for marker in self._sensitive_env)
                    variable_reference = isinstance(env_value, str) and re.fullmatch(
                        r"\$\{?[A-Z0-9_]+\}?", env_value
                    )
                    if (
                        sensitive_name
                        and isinstance(env_value, str)
                        and env_value
                        and not variable_reference
                    ):
                        findings.append(
                            OfflineMcpFinding(
                                rule_id="M-CONFIG-SECRET-001",
                                severity=Severity.HIGH,
                                confidence=0.95,
                                category="configuration_exposure",
                                message=(
                                    "MCP configuration embeds a literal secret instead of "
                                    "an environment reference"
                                ),
                                json_path=f"$/mcpServers/{name}/env/{env_name}",
                                excerpt="[redacted literal secret]",
                            )
                        )
        target_hash = _digest(dict(config))
        materialized_findings = tuple(findings)
        return OfflineMcpScanResult(
            target_hash=target_hash,
            findings=materialized_findings,
            engine_version=self.engine_version,
            scanned_strings=scanned,
            intent_assessment=_intent_assessment(
                target_hash,
                materialized_findings,
                truncated=False,
                decisive_rule_ids=self._intent_policy.offline_decisive_rule_ids,
            ),
        )
