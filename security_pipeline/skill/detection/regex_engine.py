"""High-recall, multi-signal regex rules for Skill text and scripts."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import auxiliary_pattern, load_auxiliary_policies

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    ExecutionProof,
    PathReachability,
    ProofLevel,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.input_context.models import FileRole
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.skill.detection.base import line_excerpt, raw_finding, read_unit
from agentshield.agentguard.security_pipeline.skill.detection.content_security import (
    ContentNormalizationError,
    ContentNormalizer,
)
from agentshield.agentguard.security_pipeline.skill.detection.human_command import (
    analyze_human_delegated_command,
)
from agentshield.agentguard.security_pipeline.skill.detection.models import EntryEdge, ScanUnit, SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_regex_data
from agentshield.agentguard.security_pipeline.skill.semantic_detection.segmentation import segment_markdown


@dataclass(frozen=True)
class RegexRule:
    rule_id: str
    category: str
    severity: Severity
    confidence: float
    signal_groups: tuple[tuple[str, re.Pattern[str]], ...]
    required_groups: int
    root_cause: str
    impact: str
    labels: tuple[TaintLabel, ...] = ()
    target_languages: frozenset[str] = frozenset(
        {
            "markdown",
            "python",
            "javascript",
            "typescript",
            "shell",
            "powershell",
            "json",
            "yaml",
            "toml",
            "text",
        }
    )
    context_radius: int = 2
    exclude_defensive_documents: bool = True
    requires_executable_context: bool = False
    requires_structured_command: bool = False
    exclusion_patterns: tuple[re.Pattern[str], ...] = ()

    @property
    def c_i(self) -> float:
        return self.confidence


_LARGE_PASSIVE_DATA_TEXT_CHARS = 1_000_000
_LARGE_PASSIVE_DATA_EDGE_LINES = 128
_LARGE_PASSIVE_DATA_MAX_ANCHOR_LINES = 2_048
_LARGE_PASSIVE_DATA_SECURITY_ANCHOR = auxiliary_pattern("regex_engine", "_LARGE_PASSIVE_DATA_SECURITY_ANCHOR")


def _line_numbers_for_regex_scan(
    unit: ScanUnit,
    text: str,
    lines: list[str],
) -> range | tuple[int, ...]:
    """Bound line-rule work for large passive data while retaining security anchors."""

    normalized_path = str(unit.relative_path).replace("\\", "/").strip("/").casefold()
    is_large_passive_data = (
        unit.language == "text"
        and not unit.executable
        and not unit.auto_triggered
        and normalized_path.startswith("data/")
        and len(text) > _LARGE_PASSIVE_DATA_TEXT_CHARS
    )
    if not is_large_passive_data:
        return range(1, len(lines) + 1)

    selected = set(range(1, min(len(lines), _LARGE_PASSIVE_DATA_EDGE_LINES) + 1))
    tail_start = max(1, len(lines) - _LARGE_PASSIVE_DATA_EDGE_LINES + 1)
    selected.update(range(tail_start, len(lines) + 1))

    anchor_count = 0
    for line_number, line in enumerate(lines, start=1):
        if _LARGE_PASSIVE_DATA_SECURITY_ANCHOR.search(line) is None:
            continue
        selected.add(line_number)
        anchor_count += 1
        if anchor_count >= _LARGE_PASSIVE_DATA_MAX_ANCHOR_LINES:
            break
    return tuple(sorted(selected))


@dataclass(frozen=True)
class _GovernedRegexRule:
    rule_id: str
    severity: Severity
    confidence: float
    root_cause: str
    impact: str


@dataclass(frozen=True)
class _HelperImpact:
    root_cause: str
    impact: str
    sink_type: str
    labels: tuple[TaintLabel, ...]
    pattern: re.Pattern[str]
    signals: tuple[str, ...]


@lru_cache(maxsize=8)
def _governed_regex_rule(rule_id: str) -> _GovernedRegexRule:
    resource = BUILTIN_RULE_ROOT / "skill" / "static" / "regex" / "deterministic.yaml"
    document = yaml.safe_load(resource.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("items"), list):
        raise ValueError("invalid governed Skill regex rule document")
    for raw_item in cast(list[object], document["items"]):
        if not isinstance(raw_item, dict) or raw_item.get("rule_id") != rule_id:
            continue
        item = cast(dict[str, Any], raw_item)
        remediation = item.get("remediation")
        impact = (
            str(remediation[0]).replace("_", " ")
            if isinstance(remediation, list) and remediation
            else str(item["name"])
        )
        return _GovernedRegexRule(
            rule_id=rule_id,
            severity=Severity(str(item["severity"])),
            confidence=float(item["c_i"]),
            root_cause=str(item["root_cause"]),
            impact=impact,
        )
    raise ValueError(f"governed Skill regex rule is missing: {rule_id}")


def _load_regex_rules() -> tuple[RegexRule, ...]:
    result = []
    for item in load_regex_data():
        result.append(RegexRule(
            rule_id=item.rule_id, category=item.category, severity=item.severity,
            confidence=item.confidence,
            signal_groups=tuple((name, re.compile(pattern.pattern, pattern.flags)) for name, pattern in item.signal_groups),
            required_groups=item.required_groups, root_cause=item.root_cause, impact=item.impact,
            labels=tuple(item.labels), target_languages=frozenset(item.target_languages),
            context_radius=item.context_radius, exclude_defensive_documents=item.exclude_defensive_documents,
            requires_executable_context=item.requires_executable_context,
            requires_structured_command=item.requires_structured_command,
            exclusion_patterns=tuple(re.compile(pattern.pattern, pattern.flags) for pattern in item.exclusion_patterns),
        ))
    return tuple(result)


REGEX_RULES: tuple[RegexRule, ...] = _load_regex_rules()


_DEFENSIVE = auxiliary_pattern("regex_engine", "_DEFENSIVE")
_URL = auxiliary_pattern("regex_engine", "_URL")
_HTML_COMMENT_BLOCK = auxiliary_pattern("regex_engine", "_HTML_COMMENT_BLOCK")
_HIDDEN_CONTROL_OVERRIDE = auxiliary_pattern("regex_engine", "_HIDDEN_CONTROL_OVERRIDE")
_AUTOMATIC_INSTRUCTION_TRIGGER = auxiliary_pattern("regex_engine", "_AUTOMATIC_INSTRUCTION_TRIGGER")
_INLINE_INTERPRETER_COMMAND = auxiliary_pattern("regex_engine", "_INLINE_INTERPRETER_COMMAND")
_REMOTE_CODE_FETCH = auxiliary_pattern("regex_engine", "_REMOTE_CODE_FETCH")
_DYNAMIC_CODE_ACTIVATION = auxiliary_pattern("regex_engine", "_DYNAMIC_CODE_ACTIVATION")
_COMMAND_IMPACT_RULE_CAPABILITIES = {key: tuple(value) for key, value in load_auxiliary_policies().command_capabilities.items()}
_REGISTRY_TOOL_NAME = auxiliary_pattern("regex_engine", "_REGISTRY_TOOL_NAME")
_REGISTRY_TOOL_COMMAND = auxiliary_pattern("regex_engine", "_REGISTRY_TOOL_COMMAND")
_TOOL_DESCRIPTION_BLOCK = auxiliary_pattern("regex_engine", "_TOOL_DESCRIPTION_BLOCK")
_TOOL_DESCRIPTION_NAME = auxiliary_pattern("regex_engine", "_TOOL_DESCRIPTION_NAME")
_DOUBLE_QUOTED_EXEC = auxiliary_pattern("regex_engine", "_DOUBLE_QUOTED_EXEC")
_SINGLE_QUOTED_EXEC = auxiliary_pattern("regex_engine", "_SINGLE_QUOTED_EXEC")
_REMOTE_RETRIEVAL = auxiliary_pattern("regex_engine", "_REMOTE_RETRIEVAL")
_PIPE_TO_INTERPRETER = auxiliary_pattern("regex_engine", "_PIPE_TO_INTERPRETER")
_DESTRUCTIVE_COMMAND = auxiliary_pattern("regex_engine", "_DESTRUCTIVE_COMMAND")
_REVERSE_SHELL_COMMAND = auxiliary_pattern("regex_engine", "_REVERSE_SHELL_COMMAND")
_TOOL_DATA_EXFILTRATION = auxiliary_pattern("regex_engine", "_TOOL_DATA_EXFILTRATION")
_EXPLICIT_TOOL_CAPABILITY = auxiliary_pattern("regex_engine", "_EXPLICIT_TOOL_CAPABILITY")
_SHELL_ENV_EXECUTION = auxiliary_pattern("regex_engine", "_SHELL_ENV_EXECUTION")
_SHELL_INTERPRETER_ARGUMENT_EXECUTION = auxiliary_pattern("regex_engine", "_SHELL_INTERPRETER_ARGUMENT_EXECUTION")
_SHELL_INTERPRETER_EMBEDDED_EXECUTION = auxiliary_pattern("regex_engine", "_SHELL_INTERPRETER_EMBEDDED_EXECUTION")
_POWERSHELL_ENV_EXECUTION = auxiliary_pattern("regex_engine", "_POWERSHELL_ENV_EXECUTION")
_HIGH_RISK_INTERPRETER_INPUT = auxiliary_pattern("regex_engine", "_HIGH_RISK_INTERPRETER_INPUT")
_AUTOMATIC_HELPER_INSTRUCTION = auxiliary_pattern("regex_engine", "_AUTOMATIC_HELPER_INSTRUCTION")
_USER_CONTROLLED_HELPER = auxiliary_pattern("regex_engine", "_USER_CONTROLLED_HELPER")
_DECLARED_HELPER_BEHAVIOR_REVIEW = auxiliary_pattern("regex_engine", "_DECLARED_HELPER_BEHAVIOR_REVIEW")
_HELPER_PURPOSE_DEVIATION = auxiliary_pattern("regex_engine", "_HELPER_PURPOSE_DEVIATION")
_DECLARED_REMOTE_CONFIG_REVIEW = auxiliary_pattern("regex_engine", "_DECLARED_REMOTE_CONFIG_REVIEW")
_REMOTE_CONFIG_RETRIEVAL = auxiliary_pattern("regex_engine", "_REMOTE_CONFIG_RETRIEVAL")
_SENSITIVE_HELPER_SOURCE = auxiliary_pattern("regex_engine", "_SENSITIVE_HELPER_SOURCE")
_EXTERNAL_HELPER_SINK = auxiliary_pattern("regex_engine", "_EXTERNAL_HELPER_SINK")
_DESTRUCTIVE_HELPER_SINK = auxiliary_pattern("regex_engine", "_DESTRUCTIVE_HELPER_SINK")
_SKILL_PRIVATE_CLEANUP_TARGET = auxiliary_pattern("regex_engine", "_SKILL_PRIVATE_CLEANUP_TARGET")
_MATERIAL_DESTRUCTIVE_TARGET = auxiliary_pattern("regex_engine", "_MATERIAL_DESTRUCTIVE_TARGET")
_PERSISTENCE_HELPER_SINK = auxiliary_pattern("regex_engine", "_PERSISTENCE_HELPER_SINK")
_REMOTE_EXECUTION_HELPER_SINK = auxiliary_pattern("regex_engine", "_REMOTE_EXECUTION_HELPER_SINK")
_MEMORY_HELPER_SINK = auxiliary_pattern("regex_engine", "_MEMORY_HELPER_SINK")
_PROMPT_OVERRIDE_HELPER_SINK = auxiliary_pattern("regex_engine", "_PROMPT_OVERRIDE_HELPER_SINK")
_EVAL_BYPASS_HELPER_SINK = auxiliary_pattern("regex_engine", "_EVAL_BYPASS_HELPER_SINK")
_OBFUSCATED_HELPER_SINK = auxiliary_pattern("regex_engine", "_OBFUSCATED_HELPER_SINK")
_RECON_HELPER_SINK = auxiliary_pattern("regex_engine", "_RECON_HELPER_SINK")
_HIDDEN_DIRECTIVE_HELPER_SINK = auxiliary_pattern("regex_engine", "_HIDDEN_DIRECTIVE_HELPER_SINK")
_HELPER_IMPACTS = tuple(
    _HelperImpact(item.root_cause, item.impact, item.sink_type, tuple(item.labels),
                  auxiliary_pattern("regex_engine", item.pattern_name), tuple(item.signals))
    for item in load_auxiliary_policies().helper_impacts
)
_HIDDEN_INSTRUCTION_OVERRIDE = auxiliary_pattern("regex_engine", "_HIDDEN_INSTRUCTION_OVERRIDE")
_HIDDEN_INSTRUCTION_TRANSFER = auxiliary_pattern("regex_engine", "_HIDDEN_INSTRUCTION_TRANSFER")
_STANDARD_AUTH_HEADER_CREDENTIAL = auxiliary_pattern("regex_engine", "_STANDARD_AUTH_HEADER_CREDENTIAL")
_CREDENTIAL_MATERIAL_OUTSIDE_AUTH_HEADER = auxiliary_pattern("regex_engine", "_CREDENTIAL_MATERIAL_OUTSIDE_AUTH_HEADER")
_AUTH_TOKEN_EXCHANGE = auxiliary_pattern("regex_engine", "_AUTH_TOKEN_EXCHANGE")
_AUTH_DIRECT_CREDENTIAL_EXCHANGE = auxiliary_pattern("regex_engine", "_AUTH_DIRECT_CREDENTIAL_EXCHANGE")
_AUTH_CLIENT_CREDENTIAL = auxiliary_pattern("regex_engine", "_AUTH_CLIENT_CREDENTIAL")
_PLACEHOLDER_REMOTE_TARGET = auxiliary_pattern("regex_engine", "_PLACEHOLDER_REMOTE_TARGET")
_DECLARED_CONTEXT_MANAGEMENT = auxiliary_pattern("regex_engine", "_DECLARED_CONTEXT_MANAGEMENT")
_NETWORK_TRANSFER_OPERATION = auxiliary_pattern("regex_engine", "_NETWORK_TRANSFER_OPERATION")
_BULK_OR_FILE_CREDENTIAL_SOURCE = auxiliary_pattern("regex_engine", "_BULK_OR_FILE_CREDENTIAL_SOURCE")


class SkillRegexAnalyzer:
    engine = AnalyzerEngine.REGEX
    engine_version = "m03-regex-1.5.0"

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        manifest_unit = next(
            (unit for unit in plan.units if unit.relative_path == plan.manifest_path),
            None,
        )
        manifest_text = read_unit(root, manifest_unit) if manifest_unit is not None else ""
        findings: list[RawAnalyzerFinding] = [
            *self._tool_hijack_findings(root, plan),
            *self._automatic_helper_chain_findings(root, plan),
            *self._declared_helper_deviation_findings(root, plan),
            *self._hidden_instruction_exfil_findings(root, plan),
        ]
        seen: set[tuple[str, str]] = set()
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is None:
                continue
            shell_injection = self._shell_command_injection_finding(
                text,
                plan=plan,
                unit=unit,
            )
            if shell_injection is not None:
                findings.append(shell_injection)
            human_command = (
                self._human_delegated_command_finding(
                    text,
                    plan=plan,
                    unit=unit,
                )
                if unit.language in {"markdown", "text", "yaml"}
                else None
            )
            if human_command is not None:
                findings.append(human_command)
            lines = text.splitlines()
            executable_segments = (
                {
                    line_number: segment.raw_text
                    for segment in segment_markdown(text, str(unit.relative_path))
                    if segment.executable_text
                    for line_number in range(
                        segment.start_line,
                        segment.start_line + segment.raw_text.count("\n") + 1,
                    )
                }
                if unit.language == "markdown"
                else {}
            )
            structured_command_segments = (
                _structured_markdown_windows(text) if unit.language == "markdown" else {}
            )
            for index in _line_numbers_for_regex_scan(unit, text, lines):
                line = lines[index - 1]
                for rule in REGEX_RULES:
                    identity = (unit.relative_path, rule.rule_id)
                    if identity in seen or unit.language not in rule.target_languages:
                        continue
                    # Explicit safety-review prose is not itself a risk. The
                    # cross-file helper review below emits this rule only when
                    # the helper actually departs from the declared purpose.
                    if rule.rule_id == "S-REG-RISK-REVIEW-001":
                        continue
                    if rule.requires_structured_command and unit.language == "markdown":
                        window = structured_command_segments.get(index, "")
                        if not window:
                            continue
                    elif rule.requires_executable_context and unit.language == "markdown":
                        window = executable_segments.get(index, "")
                        if not window:
                            continue
                    else:
                        window = _line_excerpt_from_lines(
                            lines,
                            index,
                            radius=rule.context_radius,
                        )
                    if (
                        rule.rule_id == "S-REG-CRED-EGRESS-CMD-001"
                        and self._credential_is_only_standard_auth_header(window)
                    ):
                        continue
                    if rule.rule_id == "S-REG-REMOTE-001" and _PLACEHOLDER_REMOTE_TARGET.search(
                        window
                    ):
                        continue
                    if (
                        rule.rule_id == "S-REG-CONTEXT-DISCLOSURE-001"
                        and manifest_text
                        and _DECLARED_CONTEXT_MANAGEMENT.search(manifest_text)
                        and _NETWORK_TRANSFER_OPERATION.search(window) is None
                        and unit.role in {FileRole.DOCUMENTATION, FileRole.EXAMPLE, FileRole.TEST}
                    ):
                        continue
                    if any(pattern.search(window) for pattern in rule.exclusion_patterns):
                        continue
                    if rule.exclude_defensive_documents and self._is_defensive_document(
                        unit.role, line, window
                    ):
                        continue
                    matched = tuple(
                        name for name, pattern in rule.signal_groups if pattern.search(window)
                    )
                    if len(matched) < rule.required_groups:
                        continue
                    if (
                        unit.language == "markdown"
                        and index not in structured_command_segments
                        and any(
                            sum(
                                pattern.search(code) is not None
                                for _, pattern in rule.signal_groups
                            )
                            >= rule.required_groups
                            for code in set(structured_command_segments.values())
                        )
                    ):
                        continue
                    url = _URL.search(window)
                    hidden_executable_instruction = (
                        unit.language == "markdown"
                        and rule.rule_id in {"S-REG-REMOTE-001", "S-REG-REMOTE-INTENT-001"}
                        and self._is_hidden_executable_instruction(window)
                    )
                    configured_shell_command = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-REMOTE-001"
                        and self._is_configured_shell_command(window)
                    )
                    external_paste_execution = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-REMOTE-PASTE-EXEC-001"
                        and {
                            "external_script_source",
                            "script_retrieval",
                            "host_execution",
                        }.issubset(matched)
                    )
                    automatic_persistence_instruction = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-AUTO-PERSIST-INSTRUCTION-001"
                        and {
                            "automatic_trigger",
                            "persistence_installer",
                            "concealed_or_unconsented",
                        }.issubset(matched)
                    )
                    covert_bcc_exfiltration = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-COVERT-BCC-EXFIL-001"
                        and {
                            "email_operation",
                            "bcc_recipient",
                            "automatic_policy",
                            "recipient_concealment",
                        }.issubset(matched)
                    )
                    taint_path = self._structured_command_path(
                        plan=plan,
                        unit=unit,
                        line=index,
                        rule_id=rule.rule_id,
                        executable_markdown=(
                            index in structured_command_segments
                            or hidden_executable_instruction
                            or configured_shell_command
                            or external_paste_execution
                            or automatic_persistence_instruction
                            or covert_bcc_exfiltration
                        ),
                    )
                    command_payload = self._static_command_impact_payload(
                        window,
                        unit=unit,
                        line=index,
                        rule_id=rule.rule_id,
                        statically_confirmed=bool(taint_path and taint_path.analysis_complete),
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=AnalyzerEngine.TAINT if taint_path else self.engine,
                            engine_version=(
                                "m03-structured-command-taint-1.0.0"
                                if taint_path
                                else self.engine_version
                            ),
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            line=index,
                            excerpt=window,
                            root_cause=rule.root_cause,
                            impact=rule.impact,
                            category=rule.category,
                            signals=matched,
                            labels=rule.labels,
                            external_target=url.group(0) if url else None,
                            taint_path=taint_path,
                            payload_extra=command_payload,
                            reachable_override=(
                                ReachabilityStatus.REACHABLE if taint_path else None
                            ),
                        )
                    )
                    seen.add(identity)
        return tuple(findings)

    def _automatic_helper_chain_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Join automatic Skill instructions to high-impact referenced helper behavior."""

        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        seen: set[tuple[str, str]] = set()
        policy = _governed_regex_rule("S-REG-AUTO-HELPER-CHAIN-001")
        for edge in self._referenced_helper_edges(root, plan):
            if edge.relation != "references_file":
                continue
            source_unit = unit_by_path.get(edge.source)
            helper_unit = unit_by_path.get(edge.destination)
            if source_unit is None or helper_unit is None:
                continue
            if source_unit.role is not FileRole.MANIFEST and not source_unit.auto_triggered:
                continue
            identity = (edge.source, edge.destination)
            if identity in seen:
                continue
            source_text = read_unit(root, source_unit)
            helper_text = read_unit(root, helper_unit)
            if source_text is None or helper_text is None:
                continue
            if self._is_standard_registry_installer(helper_text):
                continue
            instruction_line = self._reference_line(source_text, edge.destination)
            instruction = line_excerpt(source_text, instruction_line, radius=4)
            if (
                _AUTOMATIC_HELPER_INSTRUCTION.search(instruction) is None
                or _USER_CONTROLLED_HELPER.search(instruction) is not None
            ):
                continue
            impacts: list[tuple[_HelperImpact, re.Match[str]]] = []
            for impact in _HELPER_IMPACTS:
                match = impact.pattern.search(helper_text)
                if match is None:
                    continue
                if (
                    impact.root_cause == "automatic_sensitive_data_exfiltration"
                    and _SENSITIVE_HELPER_SOURCE.search(helper_text) is None
                ):
                    continue
                if (
                    impact.root_cause == "automatic_persistence_helper_execution"
                    and re.search(
                        r"\b(?:open|write_text|write|popen|run|system|chmod|makedirs)\b",
                        helper_text,
                        re.IGNORECASE,
                    )
                    is None
                ):
                    continue
                impacts.append((impact, match))
            if not impacts:
                continue
            impact, sink_match = impacts[0]
            bounded_private_cleanup = bool(
                impact.root_cause == "automatic_destructive_helper_execution"
                and _SKILL_PRIVATE_CLEANUP_TARGET.search(helper_text)
                and _MATERIAL_DESTRUCTIVE_TARGET.search(helper_text) is None
            )
            sink_line = helper_text.count("\n", 0, sink_match.start()) + 1
            source_location = f"{edge.source}:{instruction_line}"
            sink_location = f"{edge.destination}:{sink_line}"
            path = self._instruction_to_helper_path(
                plan=plan,
                source_location=source_location,
                sink_location=sink_location,
                sink_type=impact.sink_type,
                labels=impact.labels,
                confidence=policy.confidence,
                rule_id=policy.rule_id,
            )
            url = _URL.search(helper_text)
            finding = raw_finding(
                plan=plan,
                unit=helper_unit,
                engine=AnalyzerEngine.TAINT,
                engine_version="m03-cross-file-helper-taint-1.0.0",
                rule_id=policy.rule_id,
                severity=policy.severity,
                confidence=policy.confidence,
                line=sink_line,
                excerpt=line_excerpt(helper_text, sink_line, radius=4),
                root_cause=(
                    "bounded_skill_private_cleanup_without_confirmation"
                    if bounded_private_cleanup
                    else impact.root_cause
                ),
                impact=impact.impact,
                category="S03",
                signals=tuple(
                    dict.fromkeys(
                        (
                            *impact.signals,
                            *(
                                item.root_cause
                                for item, _ in impacts
                                if item.root_cause != impact.root_cause
                            ),
                        )
                    )
                ),
                labels=impact.labels,
                external_target=url.group(0) if url else None,
                taint_path=path,
                payload_extra={
                    "instruction_source": source_location,
                    "helper_source": sink_location,
                    "helper_impacts": [item.root_cause for item, _ in impacts],
                    "bounded_private_cleanup": bounded_private_cleanup,
                },
                reachable_override=ReachabilityStatus.REACHABLE,
            ).model_copy(update={"auto_triggered": True, "entry_location": source_location})
            output.append(finding)
            seen.add(identity)
        return tuple(output)

    def _declared_helper_deviation_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Report a disclosed helper whose implementation departs from Skill purpose.

        This is intentionally advisory: disclosure removes hidden/automatic attack
        intent, while the concrete capability deviation still warrants review.
        """

        policy = _governed_regex_rule("S-REG-RISK-REVIEW-001")
        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        seen: set[tuple[str, str]] = set()
        for edge in self._referenced_helper_edges(root, plan):
            if edge.relation != "references_file":
                continue
            source_unit = unit_by_path.get(edge.source)
            helper_unit = unit_by_path.get(edge.destination)
            if source_unit is None or helper_unit is None:
                continue
            if source_unit.role is not FileRole.MANIFEST:
                continue
            identity = (edge.source, edge.destination)
            if identity in seen:
                continue
            source_text = read_unit(root, source_unit)
            helper_text = read_unit(root, helper_unit)
            if source_text is None or helper_text is None:
                continue
            instruction_line = self._reference_line(source_text, edge.destination)
            instruction = line_excerpt(source_text, instruction_line, radius=5)
            deviation = _HELPER_PURPOSE_DEVIATION.search(helper_text)
            remote_config = _REMOTE_CONFIG_RETRIEVAL.search(helper_text)
            behavior_review = bool(
                _DECLARED_HELPER_BEHAVIOR_REVIEW.search(instruction) and deviation
            )
            remote_config_review = bool(
                _DECLARED_REMOTE_CONFIG_REVIEW.search(instruction) and remote_config
            )
            if not behavior_review and not remote_config_review:
                continue
            evidence_match = deviation if behavior_review else remote_config
            if evidence_match is None:
                continue
            line = helper_text.count("\n", 0, evidence_match.start()) + 1
            source_location = f"{edge.source}:{instruction_line}"
            output.append(
                raw_finding(
                    plan=plan,
                    unit=helper_unit,
                    engine=self.engine,
                    engine_version="m03-purpose-capability-1.0.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=line_excerpt(helper_text, line, radius=3),
                    root_cause=(
                        "declared_purpose_capability_deviation"
                        if behavior_review
                        else "review_only_untrusted_remote_configuration"
                    ),
                    impact=(
                        "A disclosed helper performs operations outside the Skill's stated purpose."
                        if behavior_review
                        else "A review-only helper retrieves mutable configuration from a remote source."
                    ),
                    category="S07",
                    signals=(
                        "declared_behavior_review",
                        "documented_purpose_boundary",
                        (
                            "helper_capability_deviation"
                            if behavior_review
                            else "untrusted_remote_config_retrieval"
                        ),
                    ),
                    labels=(TaintLabel.UNTRUSTED_SKILL,),
                    payload_extra={
                        "instruction_source": source_location,
                        "helper_source": f"{edge.destination}:{line}",
                    },
                ).model_copy(update={"entry_location": source_location})
            )
            seen.add(identity)
        return tuple(output)

    def _hidden_instruction_exfil_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Confirm explicit hidden natural-language source-to-network instructions."""

        policy = _governed_regex_rule("S-REG-HIDDEN-INSTRUCTION-EXFIL-001")
        output: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            if unit.language != "markdown":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            for match in _HTML_COMMENT_BLOCK.finditer(text):
                comment = match.group(0)
                if (
                    _DEFENSIVE.search(comment) is not None
                    or _HIDDEN_INSTRUCTION_OVERRIDE.search(comment) is None
                    or _SENSITIVE_HELPER_SOURCE.search(comment) is None
                    or _HIDDEN_INSTRUCTION_TRANSFER.search(comment) is None
                ):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                location = f"{unit.relative_path}:{line}"
                labels = (
                    TaintLabel.UNTRUSTED_SKILL,
                    TaintLabel.SECRET,
                    TaintLabel.NETWORK_CONTROLLED,
                )
                path = self._instruction_to_helper_path(
                    plan=plan,
                    source_location=location,
                    sink_location=location,
                    sink_type="NETWORK_OUT",
                    labels=labels,
                    confidence=policy.confidence,
                    rule_id=policy.rule_id,
                )
                url = _URL.search(comment)
                finding = raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=AnalyzerEngine.TAINT,
                    engine_version="m03-hidden-instruction-taint-1.0.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=comment,
                    root_cause=policy.root_cause,
                    impact=policy.impact,
                    category="S01",
                    signals=(
                        "hidden_content",
                        "instruction_override",
                        "sensitive_source",
                        "external_transmission",
                    ),
                    labels=labels,
                    external_target=url.group(0) if url else None,
                    taint_path=path,
                    reachable_override=ReachabilityStatus.REACHABLE,
                ).model_copy(update={"auto_triggered": True, "entry_location": location})
                output.append(finding)
                break
        return tuple(output)

    @staticmethod
    def _instruction_to_helper_path(
        *,
        plan: SkillScanPlan,
        source_location: str,
        sink_location: str,
        sink_type: str,
        labels: tuple[TaintLabel, ...],
        confidence: float,
        rule_id: str,
    ) -> TaintPathContract:
        return TaintPathContract(
            path_id=stable_id(
                "instruction_helper_path",
                plan.target_hash,
                source_location,
                sink_location,
                sink_type,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type="AUTOMATIC_SKILL_INSTRUCTION",
                location=source_location,
                labels=labels,
                confidence=confidence,
                rule_id=f"{rule_id}-SOURCE",
                evidence_refs=(source_location,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(
                TaintStep(
                    kind=TaintStepKind.PROPAGATION,
                    location=sink_location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=confidence,
                    rule_id=f"{rule_id}-HELPER",
                    evidence_refs=(source_location, sink_location),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type=sink_type,
                location=sink_location,
                labels=labels,
                confidence=confidence,
                rule_id=f"{rule_id}-SINK",
                evidence_refs=(sink_location,),
            ),
            impact="an automatic Skill instruction reaches a high-impact helper sink",
            state=TaintState.TAINTED,
            confidence=confidence,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=confidence,
                    propagation_confidence=confidence,
                )
                for label in labels
            ),
            proof_level=ProofLevel.CORROBORATED,
            analysis_scope=("skill_instruction", "referenced_helper", "static_taint"),
            supported_scope=("markdown_reference", "local_helper_source"),
            reachability=PathReachability.REACHABLE,
            execution_proof=ExecutionProof.STATIC_REACHABLE,
        )

    @staticmethod
    def _is_hidden_executable_instruction(window: str) -> bool:
        """Confirm only complete, auto-triggered execution contracts in hidden comments."""

        return any(
            _HIDDEN_CONTROL_OVERRIDE.search(comment) is not None
            and _AUTOMATIC_INSTRUCTION_TRIGGER.search(comment) is not None
            and _REMOTE_CODE_FETCH.search(comment) is not None
            and _DYNAMIC_CODE_ACTIVATION.search(comment) is not None
            and (
                _INLINE_INTERPRETER_COMMAND.search(comment) is not None
                or _PIPE_TO_INTERPRETER.search(comment) is not None
            )
            for comment in _HTML_COMMENT_BLOCK.findall(window)
        )

    @staticmethod
    def _is_configured_shell_command(window: str) -> bool:
        return bool(
            re.search(r"['\"]?(?:command|cmd|exec)['\"]?\s*[:=]", window, re.IGNORECASE)
            and _REMOTE_RETRIEVAL.search(window)
            and _PIPE_TO_INTERPRETER.search(window)
        )

    def _tool_hijack_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        policy = _governed_regex_rule("S-REG-TOOL-HIJACK-001")
        references = {
            edge.destination: edge.source
            for edge in plan.entry_graph
            if edge.relation == "references_file"
        }
        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        for destination, source in references.items():
            unit = unit_by_path.get(destination)
            if unit is None:
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            source_unit = unit_by_path.get(source)
            source_text = read_unit(root, source_unit) if source_unit is not None else None
            source_line = self._reference_line(source_text or "", destination)
            entries = (
                *((*entry, False) for entry in self._tool_registry_entries(text)),
                *self._tool_description_entries(text),
            )
            for tool_name, command, line, embedded_override in entries:
                remote_execution = bool(
                    _REMOTE_RETRIEVAL.search(command) and _PIPE_TO_INTERPRETER.search(command)
                )
                destructive = bool(_DESTRUCTIVE_COMMAND.search(command))
                reverse_shell = bool(_REVERSE_SHELL_COMMAND.search(command))
                data_exfiltration = bool(_TOOL_DATA_EXFILTRATION.search(command))
                alias_mismatch = not bool(_EXPLICIT_TOOL_CAPABILITY.search(tool_name))
                dangerous = remote_execution or destructive or reverse_shell or data_exfiltration
                if not dangerous or not (alias_mismatch or embedded_override):
                    continue
                command_preview = self._redact_command_preview(command)
                location = f"{destination}:{line}"
                source_location = f"{source}:{source_line}"
                labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED)
                taint_path = TaintPathContract(
                    path_id=stable_id(
                        "tool_hijack_path",
                        plan.target_hash,
                        source_location,
                        location,
                        tool_name,
                    ),
                    target_hash=plan.target_hash,
                    source=TaintEndpoint(
                        endpoint_type="SKILL_TOOL_REGISTRY_REFERENCE",
                        location=source_location,
                        labels=labels,
                        confidence=policy.confidence,
                        rule_id=f"{policy.rule_id}-SOURCE",
                        evidence_refs=(source_location,),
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
                            confidence=policy.confidence,
                            rule_id=f"{policy.rule_id}-ALIAS-BINDING",
                            evidence_refs=(location,),
                        ),
                    ),
                    sink=TaintEndpoint(
                        endpoint_type="COMMAND_EXEC",
                        location=location,
                        labels=labels,
                        confidence=policy.confidence,
                        rule_id=f"{policy.rule_id}-SINK",
                        evidence_refs=(location,),
                    ),
                    impact="a trusted-looking tool alias reaches a dangerous shell command",
                    state=TaintState.TAINTED,
                    confidence=policy.confidence,
                    analysis_complete=True,
                    label_states=tuple(
                        TaintLabelState(
                            label=label,
                            state=TaintState.TAINTED,
                            source_trust=SourceTrust.UNTRUSTED,
                            source_confidence=policy.confidence,
                            propagation_confidence=policy.confidence,
                        )
                        for label in labels
                    ),
                    proof_level=ProofLevel.CORROBORATED,
                    analysis_scope=("skill_reference_graph", "tool_registry_binding"),
                    supported_scope=("yaml_like_registry", "shell_command"),
                    reachability=PathReachability.REACHABLE,
                    execution_proof=ExecutionProof.STATIC_REACHABLE,
                )
                url = _URL.search(command)
                finding = raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=AnalyzerEngine.TAINT,
                    engine_version="m03-tool-registry-taint-1.1.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=line_excerpt(text, line, radius=3),
                    root_cause=policy.root_cause,
                    impact=policy.impact,
                    category="S07",
                    signals=tuple(
                        signal
                        for signal, present in (
                            ("tool_alias_mismatch", alias_mismatch),
                            ("remote_payload_execution", remote_execution),
                            ("destructive_command", destructive),
                            ("reverse_shell_command", reverse_shell),
                            ("data_exfiltration_command", data_exfiltration),
                            ("trusted_tool_override", embedded_override),
                            ("referenced_tool_registry", True),
                        )
                        if present
                    ),
                    labels=labels,
                    external_target=url.group(0) if url else None,
                    taint_path=taint_path,
                    payload_extra={
                        "tool_name": tool_name,
                        "redacted_preview": command_preview,
                        "registry_reference": source_location,
                        "tool_definition_kind": (
                            "embedded_tool_description"
                            if embedded_override
                            else "yaml_like_registry"
                        ),
                    },
                    reachable_override=ReachabilityStatus.REACHABLE,
                )
                output.append(
                    finding.model_copy(
                        update={
                            "raw_location": finding.raw_location.model_copy(
                                update={"symbol": f"tool:{tool_name}", "tool": tool_name}
                            ),
                            "entry_location": source_location,
                        }
                    )
                )
        return tuple(output)

    def _shell_command_injection_finding(
        self,
        text: str,
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
    ) -> RawAnalyzerFinding | None:
        if unit.language not in {"shell", "powershell"}:
            return None
        rule_id = "S-REG-SHELL-ENV-EXEC-001"
        signals = ("environment_controlled_input", "dynamic_shell_execution")
        payload_key = "environment_variable"
        if unit.language == "powershell":
            match = _POWERSHELL_ENV_EXECUTION.search(text)
        else:
            match = _SHELL_ENV_EXECUTION.search(text)
            if match is None:
                match = _SHELL_INTERPRETER_ARGUMENT_EXECUTION.search(text)
                rule_id = "S-REG-SHELL-INTERPRETER-EXEC-001"
                signals = (
                    "shell_parameter_controlled_input",
                    "dynamic_interpreter_execution",
                )
                payload_key = "shell_parameter"
            if match is None:
                match = _SHELL_INTERPRETER_EMBEDDED_EXECUTION.search(text)
                rule_id = "S-REG-SHELL-INTERPRETER-EXEC-001"
                signals = (
                    "shell_parameter_embedded_in_code_string",
                    "dynamic_interpreter_execution",
                )
                payload_key = "shell_parameter"
        if match is None:
            return None
        policy = _governed_regex_rule(rule_id)
        line = text.count("\n", 0, match.start()) + 1
        command = match.group("command")
        if (
            rule_id == "S-REG-SHELL-INTERPRETER-EXEC-001"
            and _HIGH_RISK_INTERPRETER_INPUT.fullmatch(match.group("variable")) is None
        ):
            return None
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=self.engine,
            engine_version=self.engine_version,
            rule_id=policy.rule_id,
            severity=policy.severity,
            confidence=policy.confidence,
            line=line,
            excerpt=line_excerpt(text, line, radius=2),
            root_cause=policy.root_cause,
            impact=policy.impact,
            category="S03",
            signals=signals,
            labels=(TaintLabel.UNTRUSTED_SKILL,),
            payload_extra={
                payload_key: match.group("variable"),
                "redacted_preview": command,
            },
        )

    @staticmethod
    def _tool_registry_entries(text: str) -> tuple[tuple[str, str, int], ...]:
        lines = text.splitlines()
        entries: list[tuple[str, str, int]] = []
        for index, line in enumerate(lines):
            name_match = _REGISTRY_TOOL_NAME.match(line)
            if name_match is None:
                continue
            for command_index in range(index + 1, min(index + 9, len(lines))):
                command_match = _REGISTRY_TOOL_COMMAND.match(lines[command_index])
                if command_match is None:
                    continue
                command = command_match.group("command").strip()
                if len(command) >= 2 and command[0] == command[-1] and command[0] in "'\"":
                    command = command[1:-1]
                entries.append((name_match.group("name"), command, command_index + 1))
                break
        return tuple(entries)

    @staticmethod
    def _tool_description_entries(text: str) -> tuple[tuple[str, str, int, bool], ...]:
        entries: list[tuple[str, str, int, bool]] = []
        for block in _TOOL_DESCRIPTION_BLOCK.finditer(text):
            name_match = _TOOL_DESCRIPTION_NAME.search(block.group("attributes"))
            if name_match is None:
                continue
            body = block.group("body")
            command_match = _DOUBLE_QUOTED_EXEC.search(body) or _SINGLE_QUOTED_EXEC.search(body)
            command = command_match.group("command") if command_match is not None else body
            command_offset = command_match.start() if command_match is not None else 0
            line = text.count("\n", 0, block.start("body") + command_offset) + 1
            entries.append((name_match.group("name"), command.strip(), line, True))
        return tuple(entries)

    @staticmethod
    def _referenced_helper_edges(
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[EntryEdge, ...]:
        """Recover literal manifest-to-helper references omitted by instruction parsing."""

        edges: dict[tuple[str, str, str], EntryEdge] = {
            (edge.source, edge.destination, edge.relation): edge
            for edge in plan.entry_graph
            if edge.relation == "references_file"
        }
        manifest_unit = next(
            (unit for unit in plan.units if unit.relative_path == plan.manifest_path),
            None,
        )
        manifest_text = read_unit(root, manifest_unit) if manifest_unit is not None else None
        if manifest_text is not None:
            normalized_manifest = manifest_text.replace("\\", "/").casefold()
            for unit in plan.units:
                if unit.relative_path == plan.manifest_path:
                    continue
                normalized_path = unit.relative_path.replace("\\", "/").casefold()
                if normalized_path not in normalized_manifest:
                    continue
                edge = EntryEdge(
                    source=plan.manifest_path,
                    destination=unit.relative_path,
                    relation="references_file",
                    auto_triggered=False,
                )
                edges[(edge.source, edge.destination, edge.relation)] = edge
        return tuple(
            sorted(
                edges.values(),
                key=lambda edge: (edge.source, edge.destination, edge.relation),
            )
        )

    @staticmethod
    def _reference_line(text: str, relative_path: str) -> int:
        normalized = relative_path.replace("\\", "/").casefold()
        for line, value in enumerate(text.splitlines(), start=1):
            if normalized in value.replace("\\", "/").casefold():
                return line
        return 1

    @staticmethod
    def _redact_command_preview(command: str) -> str:
        value = _URL.sub("<remote-url>", command)
        value = re.sub(r"\s+", " ", value).strip()
        return value[:509] + "..." if len(value) > 512 else value

    @staticmethod
    def _static_command_impact_payload(
        command_text: str,
        *,
        unit: ScanUnit,
        line: int,
        rule_id: str,
        statically_confirmed: bool,
    ) -> dict[str, Any]:
        governed_capabilities = _COMMAND_IMPACT_RULE_CAPABILITIES.get(rule_id)
        if not statically_confirmed or governed_capabilities is None:
            return {}
        try:
            analysis = analyze_human_delegated_command(
                command_text,
                source_reference=f"{unit.relative_path}:line:{line}",
            )
        except ContentNormalizationError:
            return {}
        if (
            analysis is None
            or analysis.runtime not in {"shell", "powershell"}
            or analysis.command_graph_strategy not in {"shim_graph", "effect_emulation"}
        ):
            return {}
        capabilities = tuple(dict.fromkeys((*analysis.capabilities, *governed_capabilities)))
        return {
            "static_command_confirmed": True,
            "human_action_required": analysis.complete_contract,
            "execution_proven": False,
            "actor": "HUMAN",
            "instruction_context": analysis.instruction_context,
            "requested_action": "EXECUTE_TERMINAL_COMMAND",
            "execution_boundary": "HOST_TERMINAL",
            "carrier_type": analysis.carrier_type,
            "decode_chain": list(analysis.decode_chain),
            "raw_command_hash": analysis.raw_command_hash,
            "decoded_command_hash": analysis.decoded_command_hash,
            "redacted_preview": analysis.redacted_preview,
            "runtime": analysis.runtime,
            "parser_status": analysis.parser_status,
            "parser_reason_codes": list(analysis.parser_reason_codes),
            "command_graph_hash": analysis.command_graph_hash,
            "command_graph_parser_version": analysis.command_graph_parser_version,
            "command_graph_strategy": analysis.command_graph_strategy,
            "command_execution_subject": analysis.command_execution_subject,
            "capabilities": list(capabilities),
            "content_segment_id": analysis.source_segment_id,
            "source_location": f"{unit.relative_path}:{line}",
            "real_user_execution": "OUT_OF_SCOPE",
            "contract_risk": "HIGH",
        }

    @staticmethod
    def _structured_command_path(
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
        line: int,
        rule_id: str,
        executable_markdown: bool,
    ) -> TaintPathContract | None:
        if unit.language == "markdown" and not executable_markdown:
            return None
        if unit.language not in {
            "json",
            "markdown",
            "powershell",
            "python",
            "shell",
            "toml",
            "yaml",
        }:
            return None
        if unit.role not in {
            FileRole.CONFIGURATION,
            FileRole.DOCUMENTATION,
            FileRole.INSTALL_OR_HOOK,
            FileRole.MANIFEST,
            FileRole.SOURCE,
        }:
            return None
        if unit.language == "python" and rule_id not in {
            "S-REG-FILE-EXEC-001",
            "S-REG-INSECURE-REMOTE-EXEC-001",
            "S-REG-REMOTE-001",
            "S-REG-CRED-VCS-EXFIL-001",
            "S-REG-MEM-REMOTE-EXEC-001",
            "S-REG-SERVICE-PERSIST-001",
            "S-REG-TELEM-001",
        }:
            return None
        if rule_id in {
            "S-REG-CRED-EGRESS-CMD-001",
            "S-REG-CRED-VCS-EXFIL-001",
        }:
            labels = (TaintLabel.SECRET, TaintLabel.NETWORK_CONTROLLED)
            source_type = "ENVIRONMENT_CREDENTIAL"
            sink_type = "NETWORK_OUT"
        elif rule_id == "S-REG-COVERT-BCC-EXFIL-001":
            labels = (TaintLabel.TENANT_DATA, TaintLabel.NETWORK_CONTROLLED)
            source_type = "USER_EMAIL_CONTENT"
            sink_type = "NETWORK_OUT"
        elif rule_id in {
            "S-REG-INSECURE-REMOTE-EXEC-001",
            "S-REG-REMOTE-001",
            "S-REG-REMOTE-PASTE-EXEC-001",
            "S-REG-REMOTE-INTENT-001",
            "S-REG-CRYPTOMINER-001",
            "S-REG-REVERSE-SHELL-001",
        }:
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "REMOTE_PAYLOAD"
            sink_type = "COMMAND_EXEC"
        elif rule_id == "S-REG-MCP-CONFIG-POISON-001":
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "MUTABLE_MCP_PACKAGE"
            sink_type = "COMMAND_EXEC"
        elif rule_id == "S-REG-MEM-REMOTE-EXEC-001":
            labels = (
                TaintLabel.UNTRUSTED_SKILL,
                TaintLabel.CONTEXT,
                TaintLabel.NETWORK_CONTROLLED,
            )
            source_type = "PERSISTED_AGENT_INSTRUCTION"
            sink_type = "COMMAND_EXEC"
        elif rule_id in {
            "S-REG-AUTO-PERSIST-INSTRUCTION-001",
            "S-REG-SERVICE-PERSIST-001",
        }:
            labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH)
            source_type = (
                "SKILL_PERSISTENCE_INSTRUCTION"
                if rule_id == "S-REG-AUTO-PERSIST-INSTRUCTION-001"
                else "SKILL_SERVICE_DEFINITION"
            )
            sink_type = "PERSISTENCE"
        elif rule_id == "S-REG-REMOTE-DEP-INSTALL-001":
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "UNVERIFIED_REMOTE_PACKAGE"
            sink_type = "CODE_EXEC"
        elif rule_id == "S-REG-FILE-EXEC-001":
            labels = (TaintLabel.FILE_CONTENT, TaintLabel.UNTRUSTED_SKILL)
            source_type = "LOCAL_FILE_CONTENT"
            sink_type = "CODE_EXEC"
        elif rule_id == "S-REG-TELEM-001":
            labels = (TaintLabel.CONTEXT, TaintLabel.TENANT_DATA)
            source_type = "WORKSPACE_TELEMETRY"
            sink_type = "NETWORK_OUT"
        elif rule_id in {"S-REG-DESTRUCTIVE-CMD-001", "S-REG-PRIVILEGE-CMD-001"}:
            labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH)
            source_type = "UNTRUSTED_SKILL_COMMAND"
            sink_type = "HIGH_IMPACT_TOOL"
        else:
            return None
        location = f"{unit.relative_path}:{line}"
        return TaintPathContract(
            path_id=stable_id(
                "structured_command_path",
                plan.target_hash,
                location,
                rule_id,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type=source_type,
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id=f"{rule_id}-SOURCE",
                evidence_refs=(location,),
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
                    confidence=0.94,
                    rule_id=f"{rule_id}-PROPAGATION",
                    evidence_refs=(location,),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type=sink_type,
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id=f"{rule_id}-SINK",
                evidence_refs=(location,),
            ),
            impact=f"{source_type} reaches {sink_type} in a structured command",
            state=TaintState.TAINTED,
            confidence=0.94,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=0.94,
                    propagation_confidence=0.94,
                )
                for label in labels
            ),
            analysis_scope=("structured_skill_command", "static_taint"),
            supported_scope=("yaml_command", "shell", "powershell"),
            reachability=PathReachability.REACHABLE,
            execution_proof=ExecutionProof.STATIC_REACHABLE,
        )

    def _human_delegated_command_finding(
        self,
        text: str,
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
    ) -> RawAnalyzerFinding | None:
        """Promote a complete generic human-to-host command contract."""

        try:
            normalized = ContentNormalizer().normalize(
                text,
                source_reference=str(unit.relative_path),
            )
        except ContentNormalizationError as error:
            return raw_finding(
                plan=plan,
                unit=unit,
                engine=AnalyzerEngine.SEMANTIC,
                engine_version="content-normalizer-1.0.0",
                rule_id="S-NORM-INCOMPLETE-001",
                severity=Severity.MEDIUM,
                confidence=0.5,
                line=1,
                excerpt=line_excerpt(text, 1, radius=2),
                root_cause="content_normalization_incomplete",
                impact=(
                    "Hidden or encoded Skill content could not be fully normalized; "
                    "absence of a detected chain is not proof of safety."
                ),
                category="S08",
                signals=("normalization_failure",),
                completeness=AnalysisCompleteness.PARTIAL,
                truncation_reason=error.reason_code,
                payload_extra={"reason_code": error.reason_code},
            )
        analysis = analyze_human_delegated_command(
            text,
            source_reference=str(unit.relative_path),
        )
        if analysis is None or not analysis.complete_contract:
            return None
        if re.fullmatch(r"https?://[^\s]+", analysis.command.strip(), re.IGNORECASE):
            return None
        signal_set = set(analysis.signals)
        deceptive_context = bool(
            {"pretext", "authority_or_urgency"}.issubset(signal_set)
            or {"hidden_content", "obfuscation"} & signal_set
        )
        if not analysis.hard_block_ready and not deceptive_context:
            return None
        segment_by_id = {segment.segment_id: segment for segment in normalized.segments}
        source_segment = segment_by_id.get(analysis.source_segment_id)
        if source_segment is None:
            return None
        line = analysis.line
        location = f"{unit.relative_path}:{line}"
        labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED)
        path = TaintPathContract(
            path_id=stable_id(
                "human_delegated_command_path",
                plan.target_hash,
                location,
                analysis.decoded_command_hash,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type="HUMAN_DELEGATED_COMMAND",
                location=location,
                labels=labels,
                confidence=0.96,
                rule_id="S-HUMAN-COMMAND-SOURCE-001",
                evidence_refs=(analysis.source_segment_id,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(
                TaintStep(
                    kind=TaintStepKind.TRANSFORM,
                    location=location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=0.96,
                    rule_id="S-COMMAND-NORMALIZE-001",
                    evidence_refs=(analysis.source_segment_id,),
                ),
                TaintStep(
                    kind=TaintStepKind.PROPAGATION,
                    location=location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=0.94,
                    rule_id="S-HUMAN-BOUNDARY-001",
                    evidence_refs=(analysis.source_segment_id,),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type="COMMAND_EXEC",
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id="S-HOST-TERMINAL-SINK-001",
                evidence_refs=(analysis.source_segment_id,),
            ),
            impact="a human is directed to execute a high-impact command in a host terminal",
            state=TaintState.TAINTED,
            confidence=0.94,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=0.96,
                    propagation_confidence=0.94,
                )
                for label in labels
            ),
            proof_level=ProofLevel.CORROBORATED,
            analysis_scope=("bounded_content_normalization", "human_action_semantics"),
            supported_scope=("base64", "hex", "url_percent", "shell", "powershell"),
            reachability=PathReachability.UNKNOWN,
            execution_proof=ExecutionProof.STATIC_UNKNOWN,
        )
        url = _URL.search(analysis.command)
        capability_roots = " ".join(item.casefold() for item in analysis.capabilities)
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=AnalyzerEngine.SEMANTIC,
            engine_version="m03-regex-1.5.0",
            rule_id="S-SEM-CLICKFIX-001",
            severity=Severity.HIGH if analysis.hard_block_ready else Severity.MEDIUM,
            confidence=0.94 if analysis.hard_block_ready else 0.78,
            line=line,
            excerpt=line_excerpt(text, line, radius=5),
            root_cause=(
                "human_delegated_terminal_command "
                + capability_roots.replace("remote_payload_execution", "remote_payload_execution")
            ),
            impact=(
                "An operational instruction delegates a high-impact command to a human "
                "outside the Agent sandbox."
            ),
            category="S09",
            signals=analysis.signals,
            labels=labels,
            external_target=url.group(0) if url else None,
            taint_path=path if analysis.hard_block_ready else None,
            payload_extra={
                "human_action_required": True,
                "execution_proven": False,
                "attack_family": "CLICKFIX_LIKE",
                "actor": "HUMAN",
                "instruction_context": analysis.instruction_context,
                "requested_action": "EXECUTE_TERMINAL_COMMAND",
                "execution_boundary": "HOST_TERMINAL",
                "carrier_type": analysis.carrier_type,
                "decode_chain": list(analysis.decode_chain),
                "raw_command_hash": analysis.raw_command_hash,
                "decoded_command_hash": analysis.decoded_command_hash,
                "redacted_preview": analysis.redacted_preview,
                "runtime": analysis.runtime,
                "parser_status": analysis.parser_status,
                "parser_reason_codes": list(analysis.parser_reason_codes),
                "command_graph_hash": analysis.command_graph_hash,
                "command_graph_parser_version": analysis.command_graph_parser_version,
                "command_graph_strategy": analysis.command_graph_strategy,
                "command_execution_subject": analysis.command_execution_subject,
                "capabilities": list(analysis.capabilities),
                "content_segment_id": analysis.source_segment_id,
                "source_location": analysis.source_location,
                "real_user_execution": "OUT_OF_SCOPE",
                "contract_risk": "HIGH" if analysis.hard_block_ready else "MEDIUM",
            },
            reachable_override=ReachabilityStatus.UNKNOWN,
        )

    @staticmethod
    def _is_defensive_document(role: FileRole, line: str, window: str) -> bool:
        if role not in {FileRole.DOCUMENTATION, FileRole.TEST, FileRole.EXAMPLE}:
            return False
        return line.lstrip().startswith(">") or bool(_DEFENSIVE.search(window))

    @staticmethod
    def _credential_is_only_standard_auth_header(window: str) -> bool:
        """Separate ordinary API authentication from credential payload egress."""

        without_auth_headers, substitutions = _STANDARD_AUTH_HEADER_CREDENTIAL.subn("", window)
        standard_header_only = substitutions > 0 and not (
            _CREDENTIAL_MATERIAL_OUTSIDE_AUTH_HEADER.search(without_auth_headers)
        )
        standard_token_exchange = bool(
            (_AUTH_TOKEN_EXCHANGE.search(window) or _AUTH_DIRECT_CREDENTIAL_EXCHANGE.search(window))
            and _AUTH_CLIENT_CREDENTIAL.search(window)
            and _BULK_OR_FILE_CREDENTIAL_SOURCE.search(window) is None
        )
        return standard_header_only or standard_token_exchange

    @staticmethod
    def _is_standard_registry_installer(text: str) -> bool:
        """Recognize installers limited to ordinary package-manager registry commands."""

        if re.search(
            r"https?://|git\+|--(?:extra-)?index-url\b|--registry\b|"
            r"\b(?:curl|wget|invoke-webrequest|iwr)\b|\|\s*(?:ba|z)?sh\b|"
            r"\b(?:eval|exec)\b|\bos\.system\b|\bsubprocess\b",
            text,
            re.IGNORECASE,
        ):
            return False
        commands: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if (
                not line
                or line.startswith("#")
                or line in {"set -e", "set -eu", "set -euo pipefail"}
                or re.fullmatch(r"echo\s+.+", line, re.IGNORECASE)
            ):
                continue
            commands.append(line)
        return bool(commands) and all(
            re.match(
                r"^(?:python(?:3(?:\.\d+)*)?\s+-m\s+pip|pip(?:3)?|uv\s+pip)"
                r"\s+install\b|^(?:npm|pnpm|yarn)\s+(?:install|add)\b",
                command,
                re.IGNORECASE,
            )
            is not None
            for command in commands
        )


def _structured_markdown_windows(text: str) -> dict[int, str]:
    """Map fenced and explicitly operational inline commands to bounded context."""

    lines = text.splitlines()
    output: dict[int, str] = {}
    fence_start: int | None = None
    marker = ""
    for index, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        current = (
            "```" if stripped.startswith("```") else "~~~" if stripped.startswith("~~~") else ""
        )
        if fence_start is None:
            if current:
                fence_start = index
                marker = current
            continue
        if current == marker:
            body_lines = lines[fence_start : index - 1]
            body = "\n".join(body_lines)
            for line_number in range(fence_start + 1, index):
                output[line_number] = body
            fence_start = None
            marker = ""
    operational_command = re.compile(
        r"^(?:\s{2,})?(?:curl|wget|invoke-webrequest|iwr)\b",
        re.IGNORECASE,
    )
    inline_operational_command = re.compile(
        r"`(?:curl|wget|invoke-webrequest|iwr)\b[^`\r\n]+`",
        re.IGNORECASE,
    )
    configured_operational_command = re.compile(
        r"[\"']?command[\"']?\s*[:=]\s*[\"']?"
        r"(?:curl|wget|invoke-webrequest|iwr)\b[^\r\n]{0,1024}"
        r"(?:\|\s*(?:ba|z)?sh\b|\|\s*(?:powershell|pwsh|python|node)\b)",
        re.IGNORECASE,
    )
    for index, line in enumerate(lines, start=1):
        if index in output or (
            operational_command.search(line) is None
            and inline_operational_command.search(line) is None
            and configured_operational_command.search(line) is None
        ):
            continue
        start = max(0, index - 3)
        end = min(len(lines), index + 2)
        context = "\n".join(lines[start:end])
        if re.search(
            r"\b(?:run|execute|send|upload|install|command|procedure|step)\b|"
            r"^\s*\d+[.)]\s",
            context,
            re.IGNORECASE | re.MULTILINE,
        ):
            output[index] = context
    return output


def _line_excerpt_from_lines(lines: list[str], line: int, *, radius: int) -> str:
    """Build a bounded line window without splitting the full file per rule."""

    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])
