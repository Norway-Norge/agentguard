"""Validated independent runtime data for MCP source detectors."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PatternData(_Strict):
    pattern: str = Field(min_length=1)
    flags: int = Field(ge=0)

    def compile(self) -> re.Pattern[str]:
        try:
            return re.compile(self.pattern, self.flags)
        except (re.error, ValueError) as exc:
            raise ValueError(f"invalid MCP rule pattern: {exc}") from exc


class CompositeRuleData(_Strict):
    rule_id: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    groups: tuple[tuple[PatternData, ...], ...] = Field(min_length=2)

    @model_validator(mode="after")
    def validate_groups(self) -> CompositeRuleData:
        if any(not group for group in self.groups):
            raise ValueError("MCP composite rule groups must not be empty")
        for group in self.groups:
            for pattern in group:
                pattern.compile()
        return self


class CompositeDocument(_Strict):
    schema_version: Literal[1]
    default_severity: Severity
    default_confidence: float = Field(ge=0, le=1)
    rules: tuple[CompositeRuleData, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_ids(self) -> CompositeDocument:
        ids = [item.rule_id for item in self.rules]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate MCP composite rule ID")
        return self


class TreatmentData(_Strict):
    rule_id: str = Field(min_length=1)
    kind: TaintStepKind
    labels: frozenset[TaintLabel] = Field(min_length=1)
    sinks: frozenset[str] = Field(min_length=1)
    output_state: TaintState
    preconditions: tuple[str, ...] = Field(min_length=1)


class TaintDocument(_Strict):
    schema_version: Literal[1]
    sinks: dict[str, str] = Field(min_length=1)
    transforms: dict[str, str] = Field(min_length=1)
    high_impact: tuple[str, ...] = Field(min_length=1)
    lifecycle_keywords: frozenset[str] = Field(min_length=1)
    sensitive_env_markers: tuple[str, ...] = Field(min_length=1)
    sensitive_file_markers: tuple[str, ...] = Field(min_length=1)
    persistence_markers: tuple[str, ...] = Field(min_length=1)
    model_visible_parameters: tuple[str, ...] = Field(min_length=1)
    content_selector_suffixes: tuple[str, ...] = Field(min_length=1)
    indirect_content_parameters: tuple[str, ...] = Field(min_length=1)
    prompt_boundary_markers: tuple[str, ...] = Field(min_length=1)
    treatments: tuple[TreatmentData, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def unique_treatments(self) -> TaintDocument:
        ids = [item.rule_id for item in self.treatments]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate MCP taint treatment ID")
        return self


def _read(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load MCP runtime rule data {path}: {exc}") from exc


def load_yara_rules(path: Path | None = None) -> CompositeDocument:
    return CompositeDocument.model_validate(_read(path or BUILTIN_RULE_ROOT / "mcp/yara/runtime.json"))


def load_taint_rules(path: Path | None = None) -> TaintDocument:
    return TaintDocument.model_validate(_read(path or BUILTIN_RULE_ROOT / "mcp/taint/runtime.json"))
