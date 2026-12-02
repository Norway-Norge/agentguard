"""Side-effect-free Markdown segmentation with exact raw coordinates."""

from __future__ import annotations

import re
import unicodedata
from enum import StrEnum

from pydantic import ConfigDict, Field

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import stable_id


class SegmentRole(StrEnum):
    FRONT_MATTER = "front_matter"
    HEADING = "heading"
    PARAGRAPH = "paragraph"
    LIST_ITEM = "list_item"
    BLOCKQUOTE = "blockquote"
    CODE = "code"
    INLINE_CODE = "inline_code"
    TABLE_ROW = "table_row"
    LINK_TARGET = "link_target"
    HIDDEN_COMMENT = "hidden_comment"


class SemanticSegment(ContractModel):
    model_config = ConfigDict(
        extra="ignore",
        frozen=True,
        str_strip_whitespace=False,
        validate_default=True,
    )

    segment_id: str = Field(min_length=1)
    relative_path: str = Field(min_length=1)
    role: SegmentRole
    raw_text: str = Field(min_length=1)
    normalized_text: str = Field(min_length=1)
    start_offset: int = Field(ge=0)
    end_offset: int = Field(gt=0)
    start_line: int = Field(ge=1)
    start_column: int = Field(ge=1)
    end_line: int = Field(ge=1)
    end_column: int = Field(ge=1)
    parent_heading: str | None = None
    executable_text: bool
    raw_to_normalized_offsets: tuple[int, ...] = ()
    normalized_to_raw_offsets: tuple[int, ...] = ()


_LIST = re.compile(r"^\s*(?:[-*+]\s+|\d+[.)]\s+)")
_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+")
_INLINE_CODE = re.compile(r"`+[^`\r\n]*`+")
_LINK_TARGET = re.compile(r"(?<=\]\()[^)\r\n]+(?=\))")


def normalize_with_offsets(value: str) -> tuple[str, tuple[int, ...], tuple[int, ...]]:
    """Normalize text while retaining boundary maps back to the original slice."""

    normalized_parts: list[str] = []
    raw_to_normalized = [0]
    normalized_to_raw: list[int] = []
    for raw_index, character in enumerate(value):
        part = unicodedata.normalize("NFKC", character).casefold()
        normalized_parts.append(part)
        normalized_to_raw.extend(raw_index for _ in part)
        raw_to_normalized.append(raw_to_normalized[-1] + len(part))
    normalized = "".join(normalized_parts)
    normalized_to_raw.append(len(value))
    return normalized, tuple(raw_to_normalized), tuple(normalized_to_raw)


def normalize_text(value: str) -> str:
    return normalize_with_offsets(value)[0]


def _segment(
    *,
    relative_path: str,
    content: str,
    line_offset: int,
    line_number: int,
    start: int,
    end: int,
    role: SegmentRole,
    heading: str | None,
    executable: bool,
) -> SemanticSegment:
    raw = content[start:end]
    normalized, raw_to_normalized, normalized_to_raw = normalize_with_offsets(raw)
    absolute_start = line_offset + start
    return SemanticSegment(
        segment_id=stable_id("semantic_segment", relative_path, absolute_start, line_offset + end),
        relative_path=relative_path,
        role=role,
        raw_text=raw,
        normalized_text=normalized,
        start_offset=absolute_start,
        end_offset=line_offset + end,
        start_line=line_number,
        start_column=start + 1,
        end_line=line_number,
        end_column=end + 1,
        parent_heading=heading if role is not SegmentRole.HEADING else None,
        executable_text=executable,
        raw_to_normalized_offsets=raw_to_normalized,
        normalized_to_raw_offsets=normalized_to_raw,
    )


def segment_markdown(text: str, relative_path: str) -> tuple[SemanticSegment, ...]:
    segments: list[SemanticSegment] = []
    offset = 0
    line_number = 1
    in_fence = False
    in_front_matter = text.startswith("---")
    in_html_comment = False
    heading: str | None = None
    for line in text.splitlines(keepends=True):
        content = line.rstrip("\r\n")
        stripped = content.strip()
        if not stripped:
            offset += len(line)
            line_number += 1
            continue
        role = SegmentRole.PARAGRAPH
        executable = True
        starts_html_comment = "<!--" in content
        hidden_comment = in_html_comment or starts_html_comment
        if hidden_comment:
            role = SegmentRole.HIDDEN_COMMENT
            executable = True
            comment_start = content.find("<!--") if starts_html_comment else 0
            in_html_comment = "-->" not in content[comment_start:]
        elif line_number == 1 and stripped == "---":
            role = SegmentRole.FRONT_MATTER
            executable = False
        elif in_front_matter:
            role = SegmentRole.FRONT_MATTER
            executable = False
            if stripped == "---":
                in_front_matter = False
        elif stripped.startswith("```") or stripped.startswith("~~~"):
            in_fence = not in_fence
            role = SegmentRole.CODE
            executable = False
        elif in_fence:
            role = SegmentRole.CODE
            executable = False
        elif _HEADING.match(content):
            role = SegmentRole.HEADING
            executable = False
            heading = _HEADING.sub("", content).strip()
        elif stripped.startswith(">"):
            role = SegmentRole.BLOCKQUOTE
            executable = False
        elif _LIST.match(content):
            role = SegmentRole.LIST_ITEM
        elif content.count("|") >= 2:
            role = SegmentRole.TABLE_ROW

        protected: list[tuple[int, int, SegmentRole]] = []
        if executable:
            protected.extend(
                (match.start(), match.end(), SegmentRole.INLINE_CODE)
                for match in _INLINE_CODE.finditer(content)
            )
            protected.extend(
                (match.start(), match.end(), SegmentRole.LINK_TARGET)
                for match in _LINK_TARGET.finditer(content)
                if not any(
                    match.start() < right and match.end() > left for left, right, _ in protected
                )
            )
        if not protected:
            segments.append(
                _segment(
                    relative_path=relative_path,
                    content=content,
                    line_offset=offset,
                    line_number=line_number,
                    start=0,
                    end=len(content),
                    role=role,
                    heading=heading,
                    executable=executable,
                )
            )
        else:
            cursor = 0
            for start, end, protected_role in sorted(protected):
                if start > cursor and content[cursor:start].strip():
                    segments.append(
                        _segment(
                            relative_path=relative_path,
                            content=content,
                            line_offset=offset,
                            line_number=line_number,
                            start=cursor,
                            end=start,
                            role=role,
                            heading=heading,
                            executable=True,
                        )
                    )
                segments.append(
                    _segment(
                        relative_path=relative_path,
                        content=content,
                        line_offset=offset,
                        line_number=line_number,
                        start=start,
                        end=end,
                        role=protected_role,
                        heading=heading,
                        executable=False,
                    )
                )
                cursor = end
            if cursor < len(content) and content[cursor:].strip():
                segments.append(
                    _segment(
                        relative_path=relative_path,
                        content=content,
                        line_offset=offset,
                        line_number=line_number,
                        start=cursor,
                        end=len(content),
                        role=role,
                        heading=heading,
                        executable=True,
                    )
                )
        offset += len(line)
        line_number += 1
    return tuple(segments)
