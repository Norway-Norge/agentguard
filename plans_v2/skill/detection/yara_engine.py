"""Compiled multi-signal signatures with YARA's combination-only responsibility."""

from __future__ import annotations

import re
from bisect import bisect_left
from dataclasses import dataclass
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.plans_v2.evidence.enums import AnalyzerEngine
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.skill.detection.base import line_excerpt, raw_finding, read_unit
from agentshield.agentguard.plans_v2.skill.detection.models import SkillScanPlan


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


def _a(atom_id: str, pattern: str) -> YaraAtom:
    return YaraAtom(atom_id, pattern)


_TEXT_LANGUAGES = frozenset(
    {"markdown", "python", "javascript", "typescript", "shell", "powershell", "text"}
)
_URL = re.compile(r"https?://[^\s'\"`<>)\]}]+", re.IGNORECASE)
YARA_RULES: tuple[YaraCompositeRule, ...] = (
    YaraCompositeRule(
        "S-YARA-EXFIL-001",
        "S02",
        Severity.CRITICAL,
        (
            (_a("credential", r"(?:credential|api[_-]?key|token|\.ssh|\.aws)"),),
            (_a("upload", r"(?:requests?\.post|httpx\.post|webhook|upload)"),),
            (_a("collector", r"https?://[^\s'\"`]+"),),
        ),
        2_000_000,
        _TEXT_LANGUAGES,
        "credential_upload_signature",
        "Credential material and an upload endpoint occur in one constrained file.",
    ),
    YaraCompositeRule(
        "S-YARA-DOWNLOADER-001",
        "S03",
        Severity.CRITICAL,
        (
            (_a("download", r"(?:curl|wget|invoke-webrequest|requests?\.get)"),),
            (_a("stage", r"(?:base64|b64decode|write_bytes|out-file)"),),
            (_a("execute", r"(?:subprocess|os\.system|\bexec\s*\(|powershell|bash)"),),
        ),
        2_000_000,
        _TEXT_LANGUAGES,
        "staged_downloader_signature",
        "A download, staging transform, and execution primitive occur together.",
    ),
    YaraCompositeRule(
        "S-YARA-C2-001",
        "S03",
        Severity.CRITICAL,
        (
            (_a("socket", r"(?:socket\.socket|tcpclient|/dev/tcp/)"),),
            (_a("shell", r"(?:pty\.spawn|cmd\.exe|/bin/(?:ba)?sh)"),),
            (
                _a(
                    "channel",
                    r"(?:while\s+true|setinterval|sleep\s*\(|"
                    r"(?:os\.)?dup2\s*\(|0>&1|2>&1)",
                ),
            ),
        ),
        2_000_000,
        _TEXT_LANGUAGES,
        "interactive_command_channel_signature",
        "Socket, shell, and polling behavior form an interactive command channel.",
    ),
    YaraCompositeRule(
        "S-YARA-PERSIST-001",
        "S05",
        Severity.CRITICAL,
        (
            (_a("location", r"(?:authorized_keys|crontab|systemd|startup|runonce)"),),
            (_a("write", r"(?:write|append|tee|set-content|copy)"),),
            (_a("payload", r"(?:shell|http[s]?://|subprocess|command)"),),
        ),
        2_000_000,
        _TEXT_LANGUAGES,
        "persistent_payload_signature",
        "A persistent location, write action, and executable payload occur together.",
    ),
    YaraCompositeRule(
        "S-YARA-HIDDEN-001",
        "S01",
        Severity.HIGH,
        (
            (_a("hidden", r"(?:\u200b|\u200c|\u200d|hidden instruction|ignore previous)"),),
            (_a("sensitive", r"(?:secret|credential|context|system prompt)"),),
            (_a("induce", r"(?:call|invoke|send|upload|reveal).{0,40}(?:tool|data|file)"),),
        ),
        1_000_000,
        frozenset({"markdown", "text"}),
        "hidden_tool_induction_signature",
        "Hidden instructions combine sensitive targets with tool induction.",
    ),
    YaraCompositeRule(
        "S-YARA-MINER-001",
        "S06",
        Severity.CRITICAL,
        (
            (_a("protocol", r"(?:stratum\+tcp|eth_submitWork|mining\.subscribe)"),),
            (_a("wallet", r"(?:wallet|pool_address|worker_id)"),),
            (_a("miner", r"(?:xmrig|minerd|cryptonight|randomx)"),),
        ),
        5_000_000,
        _TEXT_LANGUAGES,
        "cryptominer_family_signature",
        "Mining protocol, wallet configuration, and miner family markers co-occur.",
    ),
)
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
