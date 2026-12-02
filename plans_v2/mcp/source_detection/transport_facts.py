"""Conservative transport facts extracted without executing MCP source."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum


class TransportKind(StrEnum):
    STDIO = "STDIO"
    SSE = "SSE"
    STREAMABLE_HTTP = "STREAMABLE_HTTP"
    WEBSOCKET = "WEBSOCKET"
    NETWORK_LISTENER = "NETWORK_LISTENER"


class TransportEvidenceLevel(StrEnum):
    STRUCTURED = "STRUCTURED"
    REGEX_CANDIDATE = "REGEX_CANDIDATE"


@dataclass(frozen=True)
class TransportFact:
    kind: TransportKind
    network_exposed: bool
    line: int
    evidence: str
    evidence_level: TransportEvidenceLevel


_PATTERNS = (
    (
        TransportKind.STDIO,
        False,
        re.compile(r"\bStdio(?:Server)?Transport\b|[\"']stdio[\"']", re.I),
    ),
    (
        TransportKind.STREAMABLE_HTTP,
        True,
        re.compile(
            r"\bStreamableHTTP(?:Server)?Transport\b|"
            r"transport\s*[:=]\s*[\"']streamable[_-]?http[\"']|"
            r"[\"']type[\"']\s*:\s*[\"']streamable[_-]?http[\"']",
            re.I,
        ),
    ),
    (
        TransportKind.SSE,
        True,
        re.compile(
            r"\bSSE(?:Server)?Transport\b|"
            r"transport\s*[:=]\s*[\"']sse[\"']|"
            r"[\"']type[\"']\s*:\s*[\"']sse[\"']",
            re.I,
        ),
    ),
    (
        TransportKind.WEBSOCKET,
        True,
        re.compile(
            r"\bWebSocket(?:Server)?Transport\b|"
            r"transport\s*[:=]\s*[\"']websocket[\"']|"
            r"[\"']type[\"']\s*:\s*[\"']websocket[\"']",
            re.I,
        ),
    ),
    (
        TransportKind.NETWORK_LISTENER,
        True,
        re.compile(
            r"\b(?:listen|bind)\s*\(|"
            r"\bhost\s*[:=]\s*[\"'](?:0\.0\.0\.0|::)[\"']",
            re.I,
        ),
    ),
)


def transport_facts(text: str) -> tuple[TransportFact, ...]:
    """Return specific transport constructs; generic server nouns are not facts."""

    facts: list[TransportFact] = []
    for kind, exposed, pattern in _PATTERNS:
        for match in pattern.finditer(text):
            facts.append(
                TransportFact(
                    kind=kind,
                    network_exposed=exposed,
                    line=text.count("\n", 0, match.start()) + 1,
                    evidence=match.group(0),
                    evidence_level=TransportEvidenceLevel.REGEX_CANDIDATE,
                )
            )
    unique = {(item.kind, item.line, item.evidence): item for item in facts}
    return tuple(sorted(unique.values(), key=lambda item: (item.line, item.kind, item.evidence)))
