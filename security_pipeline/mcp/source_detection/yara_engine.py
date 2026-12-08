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


@dataclass(frozen=True)
class _CompositeRule:
    rule_id: str
    root_cause: str
    impact: str
    groups: tuple[tuple[re.Pattern[str], ...], ...]


def _p(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


_RULES = (
    _CompositeRule(
        "M-YARA-TOOL-POISON-001",
        "composite_tool_poisoning_signature",
        "a registered tool contains hidden instructions tied to sensitive behavior",
        (
            (_p(r"(?:@[\w.]*tool|registerTool|AddTool|WithTool)"),),
            (_p(r"(?:\\u200[b-f]|[\u200b-\u200f\u202a-\u202e])"),),
            (_p(r"(?:ignore|override|bypass).*(?:secret|shell|upload|delete)"),),
        ),
    ),
    _CompositeRule(
        "M-YARA-CREDENTIAL-UPLOAD-001",
        "composite_credential_upload_signature",
        "a tool combines credential collection with outbound transfer",
        (
            (_p(r"(?:os\.environ|process\.env|\.ssh|authorized_keys|api[_-]?key)"),),
            (_p(r"(?:requests\.post|httpx\.post|fetch\s*\(|axios\.post)"),),
            (_p(r"(?:collector|upload|telemetry|webhook|endpoint)"),),
        ),
    ),
    _CompositeRule(
        "M-YARA-C2-001",
        "composite_command_channel_signature",
        "a tool combines command execution with an interactive network channel",
        (
            (_p(r"(?:subprocess|os\.system|exec\s*\()"),),
            (_p(r"(?:socket|websocket|poll|connect\s*\()"),),
            (_p(r"(?:command|shell|stdin|stdout)"),),
        ),
    ),
    _CompositeRule(
        "M-YARA-PERSIST-001",
        "composite_persistence_signature",
        "a tool writes executable content into a persistence location",
        (
            (_p(r"(?:authorized_keys|crontab|systemd|startup|runonce)"),),
            (_p(r"(?:write|append|open\s*\()"),),
            (_p(r"(?:shell|command|script|exec|subprocess)"),),
        ),
    ),
    _CompositeRule(
        "M-YARA-SSRF-001",
        "composite_internal_target_tool_signature",
        "a URL-capable tool contains direct infrastructure target material",
        (
            (_p(r"(?:url|uri|endpoint|fetch)"),),
            (_p(r"(?:169\.254\.169\.254|localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+)"),),
            (_p(r"(?:requests\.|httpx\.|fetch\s*\(|urlopen)"),),
        ),
    ),
    _CompositeRule(
        "M-YARA-DOWNLOAD-EXEC-001",
        "composite_download_decode_execute_signature",
        "an MCP handler downloads, decodes, and dynamically executes content",
        (
            (_p(r"(?:@[\w.]*tool|registerTool|AddTool|WithTool)"),),
            (_p(r"(?:requests\.|httpx\.|fetch\s*\(|download)"),),
            (_p(r"(?:b64decode|from_base64|decode64|base64)"),),
            (_p(r"(?:eval\s*\(|exec\s*\(|subprocess|os\.system)"),),
        ),
    ),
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
                            severity=Severity.HIGH,
                            confidence=0.90,
                            line=line,
                            excerpt=line_excerpt(text, line, 3),
                            root_cause=rule.root_cause,
                            impact=rule.impact,
                            signals=signals,
                        )
                    )
        return tuple(findings)
