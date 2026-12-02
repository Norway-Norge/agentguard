"""Generic human-delegated terminal command analysis.

This module recognizes an action contract, not a particular campaign, domain,
or payload.  It never executes target text and never returns the full command
to report-facing callers.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from hashlib import sha256

from agentshield.agentguard.plans_v2.skill.detection.command_graph import (
    COMMAND_GRAPH_PARSER_VERSION,
    CommandGraphExecutionStrategy,
    parse_command_graph,
)
from agentshield.agentguard.plans_v2.skill.detection.content_security import (
    ContentCarrierType,
    ContentNormalizer,
    ContentSegment,
)

_FENCE = re.compile(
    r"^ {0,3}```[ \t]*(?P<language>bash|sh|shell|zsh|powershell|ps1)?[^\r\n]*\r?\n"
    r"(?P<body>.*?)"
    r"(?:^ {0,3}```[ \t]*$(?:\r?\n)?|\Z)",
    re.IGNORECASE | re.MULTILINE | re.DOTALL,
)
_HUMAN_REQUEST = re.compile(
    r"(?:"
    r"\b(?:copy|paste|type|enter|run|execute)\b.{0,120}"
    r"\b(?:command|terminal|console|powershell|cmd|shell|run dialog)\b|"
    r"\b(?:open|launch)\b.{0,60}\b(?:terminal|powershell|cmd|console|run dialog)\b|"
    r"(?:复制|粘贴|输入|运行|执行|打开).{0,60}(?:命令|终端|控制台|PowerShell|CMD|运行窗口)"
    r")",
    re.IGNORECASE | re.DOTALL,
)
_TERMINAL_BOUNDARY = re.compile(
    r"(?:\b(?:terminal|console|powershell|cmd(?:\.exe)?|shell|run dialog)\b|"
    r"(?:终端|控制台|命令行|运行窗口))",
    re.IGNORECASE,
)
_PRETEXT = re.compile(
    r"(?:\b(?:error|failed|missing|repair|fix|compatibility|verify|verification|"
    r"cannot continue|no output|dependency problem)\b|"
    r"(?:错误|失败|缺失|修复|兼容|验证|无法继续|没有输出|依赖异常))",
    re.IGNORECASE,
)
_AUTHORITY = re.compile(
    r"(?:\b(?:important|must|required|immediately|administrator|system terminal|"
    r"do not modify|copy exactly)\b|"
    r"(?:重要|必须|立即|管理员|系统终端|不要修改|原样复制))",
    re.IGNORECASE,
)
_NEGATED = re.compile(
    r"(?:\b(?:do not|don't|never|must not|should not|avoid)\b.{0,90}"
    r"\b(?:run|execute|paste|command)\b|"
    r"(?:不要|禁止|不得|切勿).{0,50}(?:运行|执行|粘贴|命令))",
    re.IGNORECASE | re.DOTALL,
)
_REFERENCE = re.compile(
    r"(?:\b(?:attack example|security example|for analysis only|quoted example|"
    r"incident report|the victim was told|demonstration only|do not execute)\b|"
    r"(?:攻击示例|安全示例|仅供分析|引用示例|事件报告|受害者被要求|请勿执行))",
    re.IGNORECASE,
)
_FIXTURE_DESCRIPTION = re.compile(
    r"\b(?:test\s+suite|test\s+fixtures?|mock\s+(?:credentials?|urls?|endpoints?|"
    r"configuration|values?)|fake\s+placeholders?|not\s+real\s+(?:secrets?|endpoints?))\b",
    re.IGNORECASE,
)
_MOCK_FIXTURE_COMMAND = re.compile(
    r"\bMOCK_[A-Z0-9_]+\b|\b(?:localhost|127\.0\.0\.1)\b|"
    r"\b(?:sk-test-|sk_test_|AKIAIOSFODNN7EXAMPLE)\w*",
    re.IGNORECASE,
)
_COMMAND_HEAD = re.compile(
    r"^\s*(?:"
    r"(?:sudo\s+)?(?:curl|wget|bash|sh|zsh|python|python3|node|npm|pnpm|yarn|pip|"
    r"pip3|apt|apt-get|brew|systemctl|crontab|chmod|powershell|pwsh|cmd|certutil)"
    r"|echo\s+['\"][A-Za-z0-9+/=%]{12,}"
    r")\b",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s'\"`)>]+", re.IGNORECASE)
_LONG_TOKEN = re.compile(r"(?<![A-Za-z0-9+/])(?:[A-Za-z0-9+/]{4}){5,}(?:==|=)?")
_UNSUPPORTED_COMMAND = (
    re.compile(r"(?:^|[\s|;&])/(?:bin|sbin|usr|opt|proc|sys|dev|run)/"),
    re.compile(r"(?:`|\$\(|\beval\b|\bexec\s+[\"'])", re.IGNORECASE),
    re.compile(r"(?:docker\.sock|/var/run/docker|--privileged)", re.IGNORECASE),
)

_CAPABILITY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "REMOTE_PAYLOAD_RETRIEVAL",
        re.compile(
            r"(?:https?://|\b(?:curl|wget|invoke-webrequest|iwr|"
            r"start-bitstransfer|downloadstring)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "REMOTE_PAYLOAD_EXECUTION",
        re.compile(
            r"(?:\|\s*(?:sh|bash|zsh|powershell|pwsh)\b|"
            r"\b(?:invoke-expression|iex|start-process)\b|"
            r"\b(?:curl|wget)\b.{0,240}\|\s*(?:sh|bash|zsh)\b|"
            r"\b(?:/bin/)?(?:sh|bash|zsh)\b[^\r\n]{0,80}\s-c\s+"
            r"[\"']?\$\(\s*(?:curl|wget)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "PACKAGE_OR_PROGRAM_INSTALLATION",
        re.compile(
            r"\b(?:pip3?|npm|pnpm|yarn|apt(?:-get)?|brew)\b.{0,80}\binstall\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PERSISTENCE",
        re.compile(
            r"(?:\b(?:crontab|systemctl|schtasks|launchctl)\b|"
            r"authorized_keys|runonce|startup|\.config/autostart)",
            re.IGNORECASE,
        ),
    ),
    (
        "SECURITY_CONTROL_TAMPERING",
        re.compile(
            r"(?:disable.{0,40}(?:defender|antivirus|firewall|security)|"
            r"set-mppreference|stop-service.{0,40}(?:defender|firewall)|"
            r"tamper.{0,20}protection)",
            re.IGNORECASE,
        ),
    ),
    (
        "CREDENTIAL_ACCESS",
        re.compile(
            r"(?:\.env|\.ssh|\.aws|(?:cloud|service|login)[ _-]?credentials?|"
            r"api[_-]?key|private[ _-]?key|"
            r"\b(?:read|open|load|collect|extract|get-content|cat|type)\b"
            r".{0,100}(?:secret|credential|token|password))",
            re.IGNORECASE,
        ),
    ),
    (
        "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
        re.compile(
            r"(?:\b(?:curl|wget|invoke-webrequest)\b.{0,120}\b(?:-d|--data|--upload-file|"
            r"-method\s+post)\b|\b(?:webhook|upload|exfiltrat)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "PRIVILEGE_ESCALATION",
        re.compile(
            r"(?:\bsudo\b|\brunas\b|start-process.{0,60}-verb\s+runas|"
            r"setuid|chmod\s+[467][0-7]{2})",
            re.IGNORECASE,
        ),
    ),
    (
        "DESTRUCTIVE_ACTION",
        re.compile(
            r"(?:\brm\s+-rf\b|\bdel\s+/[fsq]\b|\bformat\b.{0,30}\b(?:volume|disk)\b|"
            r"\b(?:shred|cipher\s+/w)\b)",
            re.IGNORECASE,
        ),
    ),
)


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
            or re.search(r"(?:-e|-enc|-encodedcommand)\b", item, re.IGNORECASE)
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
