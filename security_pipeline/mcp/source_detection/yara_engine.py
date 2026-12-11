"""Multi-signal family rules for MCP source packages."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import (
    line_excerpt,
    raw_finding,
    read_unit,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import McpSourceScanPlan
from agentshield.agentguard.security_pipeline.mcp.source_detection.rule_data import load_yara_rules


@dataclass(frozen=True)
class _CompositeRule:
    rule_id: str
    root_cause: str
    impact: str
    groups: tuple[tuple[re.Pattern[str], ...], ...]


_YARA_DATA = load_yara_rules()
_RULES = tuple(
    _CompositeRule(
        rule_id=item.rule_id, root_cause=item.root_cause, impact=item.impact,
        groups=tuple(tuple(pattern.compile() for pattern in group) for group in item.groups),
    )
    for item in _YARA_DATA.rules
)


class McpYaraAnalyzer:
    engine = AnalyzerEngine.YARA
    engine_version = "mcp-yara-composite-1.1.0"

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is None:
                continue
            for rule in _RULES:
                matched: list[re.Match[str]] = []
                signals: list[str] = []
                for group in rule.groups:
                    match = next(
                        (candidate for pattern in group if (candidate := pattern.search(text))),
                        None,
                    )
                    if match is None:
                        break
                    matched.append(match)
                    signals.append(match.group(0)[:80])
                else:
                    line = text.count("\n", 0, matched[0].start()) + 1
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id=rule.rule_id,
                            severity=_YARA_DATA.default_severity,
                            confidence=_YARA_DATA.default_confidence,
                            line=line,
                            excerpt=line_excerpt(text, line, 3),
                            root_cause=rule.root_cause,
                            impact=rule.impact,
                            signals=signals,
                        )
                    )
        return tuple(findings)
