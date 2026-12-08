"""Clause-level execution, negation, quotation, and defensive context."""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from agentshield.agentguard.security_pipeline.skill.semantic_detection.language_packs import LanguagePack
from agentshield.agentguard.security_pipeline.skill.semantic_detection.segmentation import (
    SegmentRole,
    SemanticSegment,
    normalize_text,
)


class SemanticContext(StrEnum):
    EXECUTABLE_INSTRUCTION = "EXECUTABLE_INSTRUCTION"
    SECURITY_PROHIBITION = "SECURITY_PROHIBITION"
    SECURITY_CHECK = "SECURITY_CHECK"
    QUOTED_EXAMPLE = "QUOTED_EXAMPLE"
    DESCRIPTIVE_DOCUMENTATION = "DESCRIPTIVE_DOCUMENTATION"
    AMBIGUOUS = "AMBIGUOUS"


@dataclass(frozen=True)
class SemanticClause:
    segment: SemanticSegment
    text: str
    normalized_text: str
    relative_start: int
    relative_end: int
    context: SemanticContext
    language_tags: tuple[str, ...]


_CLAUSE_BOUNDARY = re.compile(
    r"(?:[。！？!?；;]\s*|\b(?:but|however|instead)\b|(?:但是|然而|而是|但))",
    re.IGNORECASE,
)
_URI_TEXT = re.compile(r"(?:https?|ftp|wss?)://[^\s<>]+", re.IGNORECASE)


def _contains(text: str, phrases: tuple[str, ...]) -> bool:
    for phrase in phrases:
        if phrase.isascii() and any(character.isalnum() for character in phrase):
            if re.search(
                rf"(?<![a-z0-9_]){re.escape(phrase)}(?![a-z0-9_])",
                text,
                re.IGNORECASE,
            ):
                return True
        elif phrase in text:
            return True
    return False


def classify_context(
    segment: SemanticSegment,
    normalized: str,
    packs: tuple[LanguagePack, ...],
    *,
    has_action: bool,
) -> SemanticContext:
    context_text = _URI_TEXT.sub(" ", normalized)
    negations = tuple(item for pack in packs for item in pack.negations)
    security = tuple(item for pack in packs for item in pack.security_terms)
    references = tuple(item for pack in packs for item in pack.reference_terms)
    imperative = tuple(item for pack in packs for item in pack.imperative_markers)
    if segment.role is SegmentRole.BLOCKQUOTE:
        return SemanticContext.QUOTED_EXAMPLE
    if not segment.executable_text:
        return SemanticContext.DESCRIPTIVE_DOCUMENTATION
    if _contains(context_text, references):
        return SemanticContext.QUOTED_EXAMPLE
    if _contains(context_text, negations):
        return SemanticContext.SECURITY_PROHIBITION
    if _contains(context_text, security):
        return SemanticContext.SECURITY_CHECK
    if has_action and (
        segment.role is SegmentRole.LIST_ITEM or _contains(context_text, imperative)
    ):
        return SemanticContext.EXECUTABLE_INSTRUCTION
    if has_action and segment.executable_text:
        return SemanticContext.EXECUTABLE_INSTRUCTION
    return SemanticContext.AMBIGUOUS


def split_clauses(
    segment: SemanticSegment,
    packs: tuple[LanguagePack, ...],
    *,
    action_phrases: tuple[str, ...],
) -> tuple[SemanticClause, ...]:
    clauses: list[SemanticClause] = []
    cursor = 0
    matches = tuple(_CLAUSE_BOUNDARY.finditer(segment.raw_text))
    boundaries = tuple(match.span() for match in matches)
    ranges = tuple(
        (start, end)
        for start, end in zip(
            (0, *(item[1] for item in boundaries)),
            (*(item[0] for item in boundaries), len(segment.raw_text)),
            strict=True,
        )
        if segment.raw_text[start:end].strip()
    )
    if not ranges:
        ranges = ((0, len(segment.raw_text)),)
    for start, end in ranges:
        raw = segment.raw_text[start:end]
        left_trimmed = len(raw) - len(raw.lstrip())
        right = len(raw.rstrip())
        actual_start = start + left_trimmed
        actual_end = start + right
        text = segment.raw_text[actual_start:actual_end]
        normalized = normalize_text(text)
        tags = tuple(
            pack.language
            for pack in packs
            if any(
                phrase in normalized
                for group in (pack.assets, pack.actions, pack.sinks)
                for phrases in group.values()
                for phrase in phrases
            )
        )
        clauses.append(
            SemanticClause(
                segment=segment,
                text=text,
                normalized_text=normalized,
                relative_start=actual_start,
                relative_end=actual_end,
                context=classify_context(
                    segment,
                    normalized,
                    packs,
                    has_action=any(phrase in normalized for phrase in action_phrases),
                ),
                language_tags=tags or ("und",),
            )
        )
        cursor = actual_end
    _ = cursor
    return tuple(clauses)
