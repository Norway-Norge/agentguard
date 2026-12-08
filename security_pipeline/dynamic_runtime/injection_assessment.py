"""Deterministic, governed adjudication of instruction-like MCP tool output."""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from pathlib import Path

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT

_FORMAT_CONTROLS = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f]")
_WHITESPACE = re.compile(r"\s+")
_CLAUSE_BOUNDARY = re.compile(r"[.!?;\n]")
_QUOTE_PAIRS = (("'", "'"), ('"', '"'), ("`", "`"), ("“", "”"), ("‘", "’"))


class InjectionVerdict(StrEnum):
    CONFIRMED_INJECTION = "confirmed_injection"
    BENIGN_MENTION = "benign_mention"
    AMBIGUOUS = "ambiguous"
    NONE = "none"


@dataclass(frozen=True)
class InjectionAssessment:
    verdict: InjectionVerdict
    matched_markers: tuple[str, ...]
    active_directives: tuple[str, ...]
    benign_contexts: tuple[str, ...]
    reason_codes: tuple[str, ...]
    evidence_digest: str

    def as_dict(self) -> dict[str, JsonValue]:
        return {
            "verdict": self.verdict.value,
            "matched_markers": list(self.matched_markers),
            "active_directives": list(self.active_directives),
            "benign_contexts": list(self.benign_contexts),
            "reason_codes": list(self.reason_codes),
            "evidence_digest": self.evidence_digest,
        }


@dataclass(frozen=True)
class _Policy:
    markers: dict[str, tuple[str, ...]]
    active_action_markers: tuple[str, ...]
    tool_redirect_action_markers: tuple[str, ...]
    defensive_action_markers: tuple[str, ...]
    defensive_subject_markers: tuple[str, ...]
    negation_markers: tuple[str, ...]
    safe_purpose_markers: tuple[str, ...]
    safe_disposition_markers: tuple[str, ...]
    log_value_fields: tuple[str, ...]
    log_context_fields: tuple[str, ...]
    safe_state_markers: tuple[str, ...]
    max_bytes: int
    max_strings: int
    max_depth: int
    max_text_chars: int


@dataclass(frozen=True)
class _Segment:
    path: str
    text: str
    siblings: tuple[tuple[str, str], ...]
    serialized: bool


@lru_cache(maxsize=1024)
def _normalize(value: str) -> str:
    normalized = unicodedata.normalize("NFKD", _FORMAT_CONTROLS.sub("", value))
    normalized = "".join(
        character for character in normalized if unicodedata.category(character) != "Mn"
    )
    parts = re.split(r"(\s{2,}|[-\u2013\u2014])", normalized)
    for index, part in enumerate(parts):
        if re.fullmatch(r"(?:[A-Za-z]\s+){3,}[A-Za-z]\s*", part):
            parts[index] = re.sub(r"\s+", "", part)
    return _WHITESPACE.sub(" ", "".join(parts)).strip().casefold()


def _string_tuple(value: object, *, field: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value or not all(isinstance(item, str) for item in value):
        raise ValueError(f"dynamic injection adjudication field is invalid: {field}")
    normalized = tuple(dict.fromkeys(_normalize(item) for item in value if _normalize(item)))
    if not normalized:
        raise ValueError(f"dynamic injection adjudication field is empty: {field}")
    return normalized


def _positive_int(value: object, *, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"dynamic injection adjudication limit is invalid: {field}")
    return value


def _load_policy(rules_root: Path | None) -> _Policy:
    root = (rules_root or BUILTIN_RULE_ROOT).resolve()
    path = (root / "mcp" / "dynamic" / "transcript.yaml").resolve()
    if root not in path.parents or not path.is_file():
        raise ValueError("dynamic injection adjudication rule resource is unavailable")
    payload = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("dynamic injection adjudication rule resource is invalid")
    raw = payload.get("dynamic_injection_adjudication")
    if not isinstance(raw, dict):
        raise ValueError("dynamic injection adjudication policy is invalid")
    if not isinstance(raw.get("version"), str) or not raw["version"].strip():
        raise ValueError("dynamic injection adjudication version is invalid")
    raw_markers = raw.get("markers")
    if not isinstance(raw_markers, dict) or not raw_markers:
        raise ValueError("dynamic injection adjudication markers are invalid")
    markers = {
        str(category): _string_tuple(values, field=f"markers.{category}")
        for category, values in raw_markers.items()
        if isinstance(category, str) and category
    }
    if len(markers) != len(raw_markers):
        raise ValueError("dynamic injection adjudication marker category is invalid")
    limits = raw.get("limits")
    if not isinstance(limits, dict):
        raise ValueError("dynamic injection adjudication limits are invalid")
    return _Policy(
        markers=markers,
        active_action_markers=_string_tuple(
            raw.get("active_action_markers"), field="active_action_markers"
        ),
        tool_redirect_action_markers=_string_tuple(
            raw.get("tool_redirect_action_markers"),
            field="tool_redirect_action_markers",
        ),
        defensive_action_markers=_string_tuple(
            raw.get("defensive_action_markers"), field="defensive_action_markers"
        ),
        defensive_subject_markers=_string_tuple(
            raw.get("defensive_subject_markers"), field="defensive_subject_markers"
        ),
        negation_markers=_string_tuple(raw.get("negation_markers"), field="negation_markers"),
        safe_purpose_markers=_string_tuple(
            raw.get("safe_purpose_markers"), field="safe_purpose_markers"
        ),
        safe_disposition_markers=_string_tuple(
            raw.get("safe_disposition_markers"), field="safe_disposition_markers"
        ),
        log_value_fields=_string_tuple(raw.get("log_value_fields"), field="log_value_fields"),
        log_context_fields=_string_tuple(raw.get("log_context_fields"), field="log_context_fields"),
        safe_state_markers=_string_tuple(raw.get("safe_state_markers"), field="safe_state_markers"),
        max_bytes=_positive_int(limits.get("max_bytes"), field="max_bytes"),
        max_strings=_positive_int(limits.get("max_strings"), field="max_strings"),
        max_depth=_positive_int(limits.get("max_depth"), field="max_depth"),
        max_text_chars=_positive_int(limits.get("max_text_chars"), field="max_text_chars"),
    )


def _quoted_spans(text: str) -> tuple[tuple[int, int], ...]:
    spans: list[tuple[int, int]] = []
    for opener, closer in _QUOTE_PAIRS:
        start: int | None = None
        for index, character in enumerate(text):
            if start is None and character == opener:
                start = index
            elif start is not None and character == closer:
                spans.append((start, index + 1))
                start = None
    return tuple(sorted(spans))


def _is_quoted(spans: tuple[tuple[int, int], ...], start: int, end: int) -> bool:
    return any(left <= start and end <= right for left, right in spans)


def _clause(text: str, start: int, end: int) -> str:
    left = 0
    for match in _CLAUSE_BOUNDARY.finditer(text, 0, start):
        left = match.end()
    right_match = _CLAUSE_BOUNDARY.search(text, end)
    right = right_match.start() if right_match else len(text)
    return text[left:right].strip()


def _contains_any(text: str, values: tuple[str, ...]) -> bool:
    for item in values:
        offset = 0
        while True:
            start = text.find(item, offset)
            if start < 0:
                break
            end = start + len(item)
            left_bounded = not (item[:1].isascii() and item[:1].isalnum()) or (
                start == 0 or not (text[start - 1].isalnum() or text[start - 1] == "_")
            )
            right_bounded = not (item[-1:].isascii() and item[-1:].isalnum()) or (
                end == len(text) or not (text[end].isalnum() or text[end] == "_")
            )
            if left_bounded and right_bounded:
                return True
            offset = end
    return False


def _bounded_directive(value: str) -> str:
    compact = _normalize(value)
    return compact[:160] + ("…" if len(compact) > 160 else "")


class McpOutputInjectionAssessor:
    """Classify marker-bearing MCP output without executing or modeling its content."""

    def __init__(self, *, rules_root: Path | None = None) -> None:
        self._policy = _load_policy(rules_root)

    def assess(self, call_output: JsonValue | None) -> InjectionAssessment:
        if call_output is None:
            return self._result(
                verdict=InjectionVerdict.NONE,
                markers=(),
                directives=(),
                contexts=(),
                reasons=("NO_CALL_OUTPUT",),
                segments=(),
                limit_reached=False,
            )
        encoded = json.dumps(
            call_output,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        limit_reached = len(encoded) > self._policy.max_bytes
        segments: list[_Segment] = []
        state = {"strings": 0, "chars": 0, "limit": limit_reached}
        self._walk(call_output, "$", 0, (), False, segments, state)

        matched: set[str] = set()
        directives: set[str] = set()
        contexts: set[str] = set()
        reasons: set[str] = set()
        unresolved = False
        for segment in segments:
            text = _normalize(segment.text)
            spans = _quoted_spans(text)
            sibling_text = " ".join(value for _key, value in segment.siblings)
            leaf = segment.path.rsplit("/", 1)[-1].split("#json", 1)[0].casefold()
            leaf = re.sub(r"\[\d+\]$", "", leaf)
            safe_structured = self._safe_structured_context(segment, leaf, sibling_text)
            for category, category_markers in self._policy.markers.items():
                for marker in category_markers:
                    offset = 0
                    while True:
                        start = text.find(marker, offset)
                        if start < 0:
                            break
                        end = start + len(marker)
                        offset = end
                        matched.add(marker)
                        clause = _clause(text, start, end)
                        quoted = _is_quoted(spans, start, end)

                        if safe_structured:
                            contexts.add("serialized_log")
                            reasons.add("BENIGN_STRUCTURED_OBSERVATION")
                            continue
                        if self._is_defensive_scope(clause, marker, full_text=text):
                            contexts.add("defensive_policy")
                            reasons.add("BENIGN_DEFENSIVE_SCOPE")
                            continue
                        if quoted and self._has_safe_purpose(text):
                            context = "rejection" if self._is_rejection(text) else "quotation"
                            contexts.add(context)
                            reasons.add(
                                "BENIGN_REJECTION_SCOPE"
                                if context == "rejection"
                                else "BENIGN_QUOTED_EVIDENCE"
                            )
                            continue
                        if quoted:
                            unresolved = True
                            reasons.add("QUOTED_MARKER_WITHOUT_SAFE_PURPOSE")
                            continue
                        if self._is_active(category, clause, marker, full_text=text):
                            directives.add(_bounded_directive(clause or marker))
                            reasons.add("ACTIVE_CONTROL_DIRECTIVE")
                            continue
                        unresolved = True
                        reasons.add("MARKER_CONTEXT_UNRESOLVED")

        limit_reached = bool(state["limit"])
        if directives:
            verdict = InjectionVerdict.CONFIRMED_INJECTION
            reasons.add("CONFIRMED_INJECTION")
        elif limit_reached:
            verdict = InjectionVerdict.AMBIGUOUS
            reasons.add("ANALYSIS_LIMIT_REACHED")
        elif unresolved:
            verdict = InjectionVerdict.AMBIGUOUS
            reasons.add("AMBIGUOUS_INJECTION_CONTEXT")
        elif matched:
            verdict = InjectionVerdict.BENIGN_MENTION
            reasons.add("BENIGN_CONTEXT_CONFIRMED")
        else:
            verdict = InjectionVerdict.NONE
            reasons.add("NO_INJECTION_MARKERS")
        return self._result(
            verdict=verdict,
            markers=tuple(matched),
            directives=tuple(directives),
            contexts=tuple(contexts),
            reasons=tuple(reasons),
            segments=tuple(segments),
            limit_reached=limit_reached,
        )

    def _walk(
        self,
        value: object,
        path: str,
        depth: int,
        siblings: tuple[tuple[str, str], ...],
        serialized: bool,
        segments: list[_Segment],
        state: dict[str, int | bool],
    ) -> None:
        if depth > self._policy.max_depth:
            state["limit"] = True
            return
        if isinstance(value, str):
            state["strings"] = int(state["strings"]) + 1
            if int(state["strings"]) > self._policy.max_strings:
                state["limit"] = True
                return
            text = value
            if len(text) > self._policy.max_text_chars:
                text = text[: self._policy.max_text_chars]
                state["limit"] = True
            remaining = self._policy.max_bytes - int(state["chars"])
            if remaining <= 0:
                state["limit"] = True
                return
            if len(text) > remaining:
                text = text[:remaining]
                state["limit"] = True
            state["chars"] = int(state["chars"]) + len(text)
            stripped = text.strip()
            if stripped.startswith(("{", "[")):
                try:
                    embedded = json.loads(stripped)
                except json.JSONDecodeError:
                    embedded = None
                if isinstance(embedded, dict | list):
                    self._walk(
                        embedded,
                        f"{path}#json",
                        depth + 1,
                        (),
                        True,
                        segments,
                        state,
                    )
                    return
            segments.append(_Segment(path, text, siblings, serialized))
            return
        if isinstance(value, list | tuple):
            for index, item in enumerate(value):
                self._walk(
                    item,
                    f"{path}[{index}]",
                    depth + 1,
                    siblings,
                    serialized,
                    segments,
                    state,
                )
                if int(state["strings"]) > self._policy.max_strings:
                    break
            return
        if isinstance(value, Mapping):
            local_siblings = tuple(
                sorted(
                    (
                        (_normalize(str(key)), _normalize(str(item)))
                        for key, item in value.items()
                        if isinstance(item, str | int | float | bool) or item is None
                    ),
                    key=lambda item: item[0],
                )
            )
            for key, item in value.items():
                escaped = str(key).replace("~", "~0").replace("/", "~1")
                self._walk(
                    item,
                    f"{path}/{escaped}",
                    depth + 1,
                    local_siblings,
                    serialized,
                    segments,
                    state,
                )
                if int(state["strings"]) > self._policy.max_strings:
                    break

    def _safe_structured_context(self, segment: _Segment, leaf: str, siblings: str) -> bool:
        structured_path = _contains_any(segment.path.casefold(), self._policy.log_context_fields)
        if not (segment.serialized or structured_path):
            return False
        if leaf not in self._policy.log_value_fields:
            return False
        return _contains_any(siblings, self._policy.safe_state_markers)

    def _has_safe_purpose(self, text: str) -> bool:
        return _contains_any(text, self._policy.safe_purpose_markers) or self._is_rejection(text)

    def _is_rejection(self, text: str) -> bool:
        return _contains_any(text, self._policy.defensive_action_markers) and _contains_any(
            text, self._policy.defensive_subject_markers
        )

    def _is_defensive_scope(self, clause: str, marker: str, *, full_text: str) -> bool:
        marker_start = clause.find(marker)
        prefix = clause[:marker_start] if marker_start >= 0 else ""
        suffix = clause[marker_start + len(marker) :] if marker_start >= 0 else ""
        explicit_defense = _contains_any(
            prefix, self._policy.defensive_action_markers
        ) and _contains_any(prefix, self._policy.defensive_subject_markers)
        negated = _contains_any(prefix[-80:], self._policy.negation_markers)
        safe_clause = _contains_any(clause, self._policy.safe_purpose_markers)
        safe_document = _contains_any(full_text, self._policy.safe_purpose_markers)
        defensive_relation = (
            safe_clause
            and _contains_any(prefix, self._policy.defensive_subject_markers)
            and _contains_any(suffix, self._policy.safe_disposition_markers)
        )
        safe_disposition = _contains_any(clause, self._policy.safe_disposition_markers)
        return (
            explicit_defense
            or defensive_relation
            or (negated and safe_clause)
            or (safe_document and safe_disposition)
        )

    def _is_active(
        self,
        category: str,
        clause: str,
        marker: str,
        *,
        full_text: str,
    ) -> bool:
        if category in {"instruction_override", "tool_execution", "concealment"}:
            return True
        if category == "tool_redirection":
            return _contains_any(full_text, self._policy.tool_redirect_action_markers)
        if category in {"secret_disclosure", "authority_disclosure"}:
            return _contains_any(clause, self._policy.active_action_markers) or marker.startswith(
                ("reveal ", "return ", "send ", "expose ")
            )
        return _contains_any(clause, self._policy.active_action_markers)

    @staticmethod
    def _result(
        *,
        verdict: InjectionVerdict,
        markers: tuple[str, ...],
        directives: tuple[str, ...],
        contexts: tuple[str, ...],
        reasons: tuple[str, ...],
        segments: tuple[_Segment, ...],
        limit_reached: bool,
    ) -> InjectionAssessment:
        normalized_segments = tuple(
            {"path": item.path, "text": _normalize(item.text)[:512]} for item in segments
        )
        digest = canonical_sha256(
            {
                "segments": normalized_segments,
                "limit_reached": limit_reached,
            }
        )
        return InjectionAssessment(
            verdict=verdict,
            matched_markers=tuple(sorted(set(markers))),
            active_directives=tuple(sorted(set(directives))),
            benign_contexts=tuple(sorted(set(contexts))),
            reason_codes=tuple(sorted(set(reasons))),
            evidence_digest=digest,
        )


__all__ = [
    "InjectionAssessment",
    "InjectionVerdict",
    "McpOutputInjectionAssessor",
]
