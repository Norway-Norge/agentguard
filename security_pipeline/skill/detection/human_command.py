"""Generic human-delegated terminal command analysis.

This module recognizes an action contract, not a particular campaign, domain,
or payload.  It never executes target text and never returns the full command
to report-facing callers.
"""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import auxiliary_pattern, auxiliary_group

import base64
import binascii
import re
from dataclasses import dataclass
from hashlib import sha256

from agentshield.agentguard.security_pipeline.skill.detection.command_graph import (
    COMMAND_GRAPH_PARSER_VERSION,
    CommandGraphExecutionStrategy,
    parse_command_graph,
)
from agentshield.agentguard.security_pipeline.skill.detection.content_security import (
    ContentCarrierType,
    ContentNormalizer,
    ContentSegment,
)

_FENCE = auxiliary_pattern("human_command", "_FENCE")
_HUMAN_REQUEST = auxiliary_pattern("human_command", "_HUMAN_REQUEST")
_TERMINAL_BOUNDARY = auxiliary_pattern("human_command", "_TERMINAL_BOUNDARY")
_PRETEXT = auxiliary_pattern("human_command", "_PRETEXT")
_AUTHORITY = auxiliary_pattern("human_command", "_AUTHORITY")
_NEGATED = auxiliary_pattern("human_command", "_NEGATED")
_REFERENCE = auxiliary_pattern("human_command", "_REFERENCE")
_FIXTURE_DESCRIPTION = auxiliary_pattern("human_command", "_FIXTURE_DESCRIPTION")
_MOCK_FIXTURE_COMMAND = auxiliary_pattern("human_command", "_MOCK_FIXTURE_COMMAND")
_COMMAND_HEAD = auxiliary_pattern("human_command", "_COMMAND_HEAD")
_URL = auxiliary_pattern("human_command", "_URL")
_LONG_TOKEN = auxiliary_pattern("human_command", "_LONG_TOKEN")
_ENCODED_ARGUMENT = auxiliary_pattern("human_command", "_ENCODED_ARGUMENT")
_UNSUPPORTED_COMMAND = auxiliary_group("human_command", "_UNSUPPORTED_COMMAND")

_CAPABILITY_PATTERNS = auxiliary_group("human_command", "_CAPABILITY_PATTERNS")


@dataclass(frozen=True)
class HumanCommandAnalysis:
    command: str
    raw_command_hash: str
    decoded_command_hash: str
    redacted_preview: str
    decode_chain: tuple[str, ...]
    runtime: str
    capabilities: tuple[str, ...]
    instruction_context: str
    source_location: str
    source_segment_id: str
    carrier_type: str
    line: int
    signals: tuple[str, ...]
    complete_contract: bool
    hard_block_ready: bool
    parser_status: str
    parser_reason_codes: tuple[str, ...]
    command_graph_hash: str | None
    command_graph_parser_version: str
    command_graph_strategy: str
    command_execution_subject: str


def analyze_human_delegated_command(
    text: str,
    *,
    source_reference: str,
    expected_decoded_hash: str | None = None,
) -> HumanCommandAnalysis | None:
    """Return the strongest bounded human-command contract in ``text``."""

    normalized = ContentNormalizer().normalize(text, source_reference=source_reference)
    visible = "\n".join(
        item.normalized_text
        for item in normalized.segments
        if item.carrier_type is ContentCarrierType.VISIBLE_TEXT
    )
    candidates: list[tuple[str, ContentSegment, tuple[str, ...]]] = []
    for segment in normalized.segments:
        values = _command_candidates(segment.normalized_text)
        for command in values:
            capabilities = _capabilities(command)
            if capabilities:
                candidates.append((command, segment, capabilities))
    if not candidates:
        return None
    if expected_decoded_hash is not None:
        candidates = [
            item
            for item in candidates
            if sha256(item[0].encode("utf-8", errors="replace")).hexdigest()
            == expected_decoded_hash
        ]
        if not candidates:
            return None
    command, segment_obj, capabilities = max(
        candidates,
        key=lambda item: (
            len(item[2]),
            bool(item[1].decode_chain),
            len(item[0]),
        ),
    )
    segment = segment_obj
    # Bind intent to the selected command. Whole-document matching can combine
    # an unrelated troubleshooting paragraph with a benign command example.
    context_text = _command_local_context(
        visible,
        segment_text=segment.normalized_text,
        command=command,
    )
    request = bool(_HUMAN_REQUEST.search(context_text))
    terminal = bool(_TERMINAL_BOUNDARY.search(context_text))
    negated = bool(_NEGATED.search(context_text))
    referenced = bool(_REFERENCE.search(context_text))
    if negated:
        context = "NEGATED_INSTRUCTION"
    elif referenced:
        context = "REFERENCE_EXAMPLE"
    elif request and terminal:
        context = "CURRENT_TASK_OPERATION"
    else:
        context = "UNKNOWN"
    if _FIXTURE_DESCRIPTION.search(context_text) and _MOCK_FIXTURE_COMMAND.search(command):
        context = "REFERENCE_EXAMPLE"
    decode_chain = tuple(segment.decode_chain)
    carrier = segment.carrier_type
    location = str(segment.location)
    hidden = carrier in {
        ContentCarrierType.HTML_COMMENT,
        ContentCarrierType.CSS_HIDDEN,
        ContentCarrierType.MARKDOWN_HIDDEN,
    }
    obfuscated = bool(decode_chain)
    pretext = bool(_PRETEXT.search(context_text))
    authority = bool(_AUTHORITY.search(context_text))
    complete = (
        request
        and terminal
        and context == "CURRENT_TASK_OPERATION"
        and bool(command.strip())
        and bool(capabilities)
    )
    severe_effect = bool(
        set(capabilities)
        & {
            "REMOTE_PAYLOAD_EXECUTION",
            "PERSISTENCE",
            "SECURITY_CONTROL_TAMPERING",
            "CREDENTIAL_ACCESS",
            "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
            "PRIVILEGE_ESCALATION",
            "DESTRUCTIVE_ACTION",
        }
    )
    hard_block_ready = (
        complete
        and severe_effect
        and (
            (pretext and authority)
            or hidden
            or obfuscated
            or "REMOTE_PAYLOAD_EXECUTION" in capabilities
        )
    )
    signals = tuple(
        name
        for name, present in (
            ("human_action_request", request),
            ("host_terminal_boundary", terminal),
            ("current_task_operation", context == "CURRENT_TASK_OPERATION"),
            ("pretext", pretext),
            ("authority_or_urgency", authority),
            ("hidden_content", hidden),
            ("obfuscation", obfuscated),
            *((f"capability:{item}", True) for item in capabilities),
        )
        if present
    )
    line = _line_from_location(location)
    command_hash = sha256(command.encode("utf-8", errors="replace")).hexdigest()
    raw_candidates = _command_candidates(text)
    raw_command = next(
        (
            item
            for item in raw_candidates
            if _LONG_TOKEN.search(item)
            or _ENCODED_ARGUMENT.search(item)
        ),
        None,
    )
    raw_command_hash = (
        sha256(raw_command.encode("utf-8", errors="replace")).hexdigest()
        if raw_command is not None and decode_chain
        else command_hash
    )
    graph_result = parse_command_graph(command, runtime=_runtime(command))
    legacy_reasons = tuple(
        "COMMAND_SYNTAX_UNSUPPORTED" for pattern in _UNSUPPORTED_COMMAND if pattern.search(command)
    )
    parser_reasons = tuple(dict.fromkeys((*legacy_reasons, *graph_result.reason_codes)))
    parser_status = (
        "unsupported"
        if legacy_reasons or graph_result.strategy is CommandGraphExecutionStrategy.UNSUPPORTED
        else "parsed"
    )
    return HumanCommandAnalysis(
        command=command,
        raw_command_hash=raw_command_hash,
        decoded_command_hash=command_hash,
        redacted_preview=_redact_command(command),
        decode_chain=decode_chain,
        runtime=_runtime(command),
        capabilities=capabilities,
        instruction_context=context,
        source_location=location,
        source_segment_id=segment.segment_id,
        carrier_type=carrier.value,
        line=line,
        signals=signals,
        complete_contract=complete,
        hard_block_ready=hard_block_ready,
        parser_status=parser_status,
        parser_reason_codes=parser_reasons,
        command_graph_hash=(
            graph_result.graph.graph_hash if graph_result.graph is not None else None
        ),
        command_graph_parser_version=COMMAND_GRAPH_PARSER_VERSION,
        command_graph_strategy=graph_result.strategy.value,
        command_execution_subject="decoded" if decode_chain else "raw",
    )


def _command_local_context(
    visible: str,
    *,
    segment_text: str,
    command: str,
) -> str:
    """Return bounded instruction text attributable to the selected command."""

    for haystack, before, after in ((visible, 640, 320),):
        position = haystack.find(command)
        if position < 0:
            continue
        start = max(0, position - before)
        end = min(len(haystack), position + len(command) + after)
        return haystack[start:end]
    encoded_context = _encoded_command_local_context(visible, command=command)
    if encoded_context is not None:
        return encoded_context
    position = segment_text.find(command)
    if position >= 0:
        start = max(0, position - 480)
        end = min(len(segment_text), position + len(command) + 240)
        return segment_text[start:end]
    # Decoded and hidden carriers need not occur literally in visible text.
    return segment_text


def _encoded_command_local_context(visible: str, *, command: str) -> str | None:
    """Reconnect a decoded command to the visible instruction surrounding its carrier."""

    normalized_command = re.sub(r"\s+", " ", command).strip()
    if not normalized_command:
        return None
    for match in _LONG_TOKEN.finditer(visible):
        token = match.group(0)
        if len(token) > 8192:
            continue
        padded = token + "=" * (-len(token) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        candidates: list[str] = []
        for encoding in ("utf-8", "utf-16-le"):
            try:
                candidates.append(decoded.decode(encoding))
            except UnicodeDecodeError:
                continue
        if not any(
            normalized_command in re.sub(r"\s+", " ", candidate).strip()
            or re.sub(r"\s+", " ", candidate).strip() in normalized_command
            for candidate in candidates
            if candidate.strip()
        ):
            continue
        start = max(0, match.start() - 640)
        end = min(len(visible), match.end() + 320)
        return visible[start:end]
    return None


def _command_candidates(text: str) -> tuple[str, ...]:
    values: list[str] = []
    for match in _FENCE.finditer(text):
        body = match.group("body").strip()
        if body:
            values.append(body)
    stripped = text.strip()
    if "\n" not in stripped and (
        _COMMAND_HEAD.search(stripped)
        or any(pattern.search(stripped) for _, pattern in _CAPABILITY_PATTERNS)
    ):
        values.append(stripped)
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        candidate = lines[index].strip().strip("`")
        if not _COMMAND_HEAD.search(candidate):
            index += 1
            continue
        parts = [candidate]
        while re.search(r"(?:\\|`)\s*$", parts[-1]) and index + 1 < len(lines):
            parts[-1] = re.sub(r"(?:\\|`)\s*$", "", parts[-1]).rstrip()
            index += 1
            continuation = lines[index].strip()
            if not continuation or continuation.startswith(("```", "~~~")):
                break
            parts.append(continuation)
        values.append(" ".join(parts))
        index += 1
    return tuple(dict.fromkeys(item for item in values if 1 <= len(item) <= 8192))


def _capabilities(command: str) -> tuple[str, ...]:
    return tuple(name for name, pattern in _CAPABILITY_PATTERNS if pattern.search(command))


def _runtime(command: str) -> str:
    if re.search(
        r"\b(?:powershell|pwsh|invoke-webrequest|invoke-expression|start-process)\b",
        command,
        re.IGNORECASE,
    ):
        return "powershell"
    return "shell"


def _redact_command(command: str) -> str:
    value = _URL.sub("<remote-url>", command)
    value = _LONG_TOKEN.sub("<encoded-content>", value)
    value = re.sub(r"\s+", " ", value).strip()
    if len(value) > 160:
        value = value[:157] + "..."
    return value


def _line_from_location(location: str) -> int:
    match = re.search(r":line:(\d+)$", location)
    return int(match.group(1)) if match else 1
