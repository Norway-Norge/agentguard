"""Compiled multi-signal signatures with YARA's combination-only responsibility."""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection.base import line_excerpt, raw_finding, read_unit
from agentshield.agentguard.security_pipeline.skill.detection.models import SkillScanPlan
from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_yara_data


@dataclass(frozen=True)
class YaraAtom:
    atom_id: str
    pattern: str


@dataclass(frozen=True)
class YaraCompositeRule:
    rule_id: str
    category: str
    severity: Severity
    groups: tuple[tuple[YaraAtom, ...], ...]
    max_size: int
    languages: frozenset[str]
    root_cause: str
    impact: str
    max_match_span: int = 2_000


@dataclass(frozen=True)
class CompiledYaraRule:
    definition: YaraCompositeRule
    groups: tuple[tuple[re.Pattern[str], ...], ...]


class YaraRuleCompiler:
    """Compile the portable M03 signature subset used in every environment."""

    def compile(self, rule: YaraCompositeRule) -> CompiledYaraRule:
        if len(rule.groups) < 2:
            raise ValueError(f"{rule.rule_id} requires at least two independent signal groups")
        atom_ids = [atom.atom_id for group in rule.groups for atom in group]
        if len(atom_ids) != len(set(atom_ids)):
            raise ValueError(f"{rule.rule_id} has duplicate atom identifiers")
        if rule.max_size < 1 or not rule.languages or rule.max_match_span < 1:
            raise ValueError(f"{rule.rule_id} requires size and file-type constraints")
        return CompiledYaraRule(
            definition=rule,
            groups=tuple(
                tuple(re.compile(atom.pattern, re.IGNORECASE | re.MULTILINE) for atom in group)
                for group in rule.groups
            ),
        )

    def compile_all(self, rules: tuple[YaraCompositeRule, ...]) -> tuple[CompiledYaraRule, ...]:
        return tuple(self.compile(rule) for rule in rules)


_URL = re.compile(r"https?://[^\s'\"`<>)\]}]+", re.IGNORECASE)


def _load_yara_rules() -> tuple[YaraCompositeRule, ...]:
    return tuple(
        YaraCompositeRule(
            rule_id=item.rule_id, category=item.category, severity=item.severity,
            groups=tuple(tuple(YaraAtom(atom.atom_id, atom.pattern) for atom in group) for group in item.groups),
            max_size=item.max_size, languages=frozenset(item.languages),
            root_cause=item.root_cause, impact=item.impact, max_match_span=item.max_match_span,
        )
        for item in load_yara_data()
    )


YARA_RULES: tuple[YaraCompositeRule, ...] = _load_yara_rules()
COMPILED_YARA_RULES = YaraRuleCompiler().compile_all(YARA_RULES)


class SkillYaraAnalyzer:
    engine = AnalyzerEngine.YARA
    engine_version = "m03-yara-composite-1.2.0"

    def __init__(self, rules: tuple[CompiledYaraRule, ...] = COMPILED_YARA_RULES) -> None:
        self.rules = rules

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is None:
                continue
            for rule in self.rules:
                definition = rule.definition
                if (
                    len(text.encode("utf-8")) > definition.max_size
                    or unit.language not in definition.languages
                ):
                    continue
                matches = _local_composite_matches(
                    text,
                    rule.groups,
                    max_span=definition.max_match_span,
                )
                if matches is None:
                    continue
                first_offset = min(match.start() for _, match in matches)
                last_offset = max(match.end() for _, match in matches)
                line = text.count("\n", 0, first_offset) + 1
                correlation_keys = (
                    [
                        f"url:{url.casefold()}"
                        for url in sorted(
                            set(
                                _URL.findall(
                                    text[
                                        max(0, first_offset - 256) : min(
                                            len(text), last_offset + 256
                                        )
                                    ]
                                )
                            )
                        )
                    ]
                    if definition.rule_id == "S-YARA-DOWNLOADER-001"
                    else []
                )
                findings.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=definition.rule_id,
                        severity=definition.severity,
                        confidence=0.9,
                        line=line,
                        excerpt=line_excerpt(text, line, radius=2),
                        root_cause=definition.root_cause,
                        impact=definition.impact,
                        category=definition.category,
                        signals=tuple(pattern for pattern, _ in matches),
                        payload_extra=(
                            {"supply_chain_correlation_keys": correlation_keys}
                            if correlation_keys
                            else None
                        ),
                    )
                )
        return tuple(findings)


def _local_composite_matches(
    text: str,
    groups: tuple[tuple[re.Pattern[str], ...], ...],
    *,
    max_span: int,
) -> tuple[tuple[str, re.Match[str]], ...] | None:
    """Return one complete signature whose independent signals are locally related."""

    occurrences: list[list[tuple[str, re.Match[str]]]] = []
    for group in groups:
        matches = sorted(
            ((pattern.pattern, match) for pattern in group for match in pattern.finditer(text)),
            key=lambda item: item[1].start(),
        )
        if not matches:
            return None
        occurrences.append(matches)

    anchors = sorted(
        (item for matches in occurrences for item in matches),
        key=lambda item: item[1].start(),
    )
    occurrence_starts = [[item[1].start() for item in matches] for matches in occurrences]
    for _, anchor in anchors:
        selected: list[tuple[str, re.Match[str]]] = []
        for matches, starts in zip(occurrences, occurrence_starts, strict=True):
            index = bisect_left(starts, anchor.start())
            if index == len(matches):
                break
            selected.append(matches[index])
        if len(selected) != len(occurrences):
            continue
        start = min(match.start() for _, match in selected)
        end = max(match.end() for _, match in selected)
        if end - start <= max_span:
            return tuple(selected)
    return None
