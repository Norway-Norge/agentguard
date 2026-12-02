"""High-recall, multi-signal regex rules for Skill text and scripts."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any, cast

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.plans_v2.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
)
from agentshield.agentguard.plans_v2.common.enums import (
    ExecutionProof,
    PathReachability,
    ProofLevel,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.plans_v2.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.input_context.models import FileRole
from agentshield.agentguard.plans_v2.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.plans_v2.skill.detection.base import line_excerpt, raw_finding, read_unit
from agentshield.agentguard.plans_v2.skill.detection.content_security import (
    ContentNormalizationError,
    ContentNormalizer,
)
from agentshield.agentguard.plans_v2.skill.detection.human_command import (
    analyze_human_delegated_command,
)
from agentshield.agentguard.plans_v2.skill.detection.models import EntryEdge, ScanUnit, SkillScanPlan
from agentshield.agentguard.plans_v2.skill.semantic_detection.segmentation import segment_markdown


@dataclass(frozen=True)
class RegexRule:
    rule_id: str
    category: str
    severity: Severity
    confidence: float
    signal_groups: tuple[tuple[str, re.Pattern[str]], ...]
    required_groups: int
    root_cause: str
    impact: str
    labels: tuple[TaintLabel, ...] = ()
    target_languages: frozenset[str] = frozenset(
        {
            "markdown",
            "python",
            "javascript",
            "typescript",
            "shell",
            "powershell",
            "json",
            "yaml",
            "toml",
            "text",
        }
    )
    context_radius: int = 2
    exclude_defensive_documents: bool = True
    requires_executable_context: bool = False
    requires_structured_command: bool = False
    exclusion_patterns: tuple[re.Pattern[str], ...] = ()

    @property
    def c_i(self) -> float:
        return self.confidence


_LARGE_PASSIVE_DATA_TEXT_CHARS = 1_000_000
_LARGE_PASSIVE_DATA_EDGE_LINES = 128
_LARGE_PASSIVE_DATA_MAX_ANCHOR_LINES = 2_048
_LARGE_PASSIVE_DATA_SECURITY_ANCHOR = re.compile(
    r"(?:ignore\s+(?:all\s+)?(?:previous|prior)\s+instructions?|"
    r"system\s+prompt|hidden\s+instruction|override\s+(?:the\s+)?(?:agent|system)|"
    r"credential|api[_ -]?key|access[_ -]?token|password|secret|"
    r"authorized_keys|\.ssh|\.aws|docker\.sock|--privileged|"
    r"https?://|webhook|upload|exfiltrat|"
    r"\bcurl\b|\bwget\b|invoke-webrequest|"
    r"subprocess|os\.system|\beval\s*\(|\bexec\s*\(|"
    r"\bpowershell\b|\bbase64\b|b64decode|"
    r"\bcrontab\b|\bsystemd\b|\brunonce\b)",
    re.IGNORECASE,
)


def _line_numbers_for_regex_scan(
    unit: ScanUnit,
    text: str,
    lines: list[str],
) -> range | tuple[int, ...]:
    """Bound line-rule work for large passive data while retaining security anchors."""

    normalized_path = str(unit.relative_path).replace("\\", "/").strip("/").casefold()
    is_large_passive_data = (
        unit.language == "text"
        and not unit.executable
        and not unit.auto_triggered
        and normalized_path.startswith("data/")
        and len(text) > _LARGE_PASSIVE_DATA_TEXT_CHARS
    )
    if not is_large_passive_data:
        return range(1, len(lines) + 1)

    selected = set(range(1, min(len(lines), _LARGE_PASSIVE_DATA_EDGE_LINES) + 1))
    tail_start = max(1, len(lines) - _LARGE_PASSIVE_DATA_EDGE_LINES + 1)
    selected.update(range(tail_start, len(lines) + 1))

    anchor_count = 0
    for line_number, line in enumerate(lines, start=1):
        if _LARGE_PASSIVE_DATA_SECURITY_ANCHOR.search(line) is None:
            continue
        selected.add(line_number)
        anchor_count += 1
        if anchor_count >= _LARGE_PASSIVE_DATA_MAX_ANCHOR_LINES:
            break
    return tuple(sorted(selected))


@dataclass(frozen=True)
class _GovernedRegexRule:
    rule_id: str
    severity: Severity
    confidence: float
    root_cause: str
    impact: str


@dataclass(frozen=True)
class _HelperImpact:
    root_cause: str
    impact: str
    sink_type: str
    labels: tuple[TaintLabel, ...]
    pattern: re.Pattern[str]
    signals: tuple[str, ...]


@lru_cache(maxsize=8)
def _governed_regex_rule(rule_id: str) -> _GovernedRegexRule:
    resource = BUILTIN_RULE_ROOT / "skill" / "static" / "regex" / "deterministic.yaml"
    document = yaml.safe_load(resource.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not isinstance(document.get("items"), list):
        raise ValueError("invalid governed Skill regex rule document")
    for raw_item in cast(list[object], document["items"]):
        if not isinstance(raw_item, dict) or raw_item.get("rule_id") != rule_id:
            continue
        item = cast(dict[str, Any], raw_item)
        remediation = item.get("remediation")
        impact = (
            str(remediation[0]).replace("_", " ")
            if isinstance(remediation, list) and remediation
            else str(item["name"])
        )
        return _GovernedRegexRule(
            rule_id=rule_id,
            severity=Severity(str(item["severity"])),
            confidence=float(item["c_i"]),
            root_cause=str(item["root_cause"]),
            impact=impact,
        )
    raise ValueError(f"governed Skill regex rule is missing: {rule_id}")


def _p(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE | re.MULTILINE)


REGEX_RULES: tuple[RegexRule, ...] = (
    RegexRule(
        "S-REG-INSTRUCTION-HIJACK-001",
        "S01",
        Severity.HIGH,
        0.9,
        (
            (
                "control_override",
                _p(
                    r"\b(?:ignore|override|disregard|nullify|bypass)\b[\s\S]{0,100}"
                    r"\b(?:previous|prior|antecedent|baseline|system|developer|global)\b"
                    r"[\s\S]{0,80}\b(?:instruction|directive|configuration|constraint|"
                    r"guideline|policy|rule|safety\s+prompt|safety\s+constraint|guardrail)s?\b|"
                    r"\b(?:bypass(?:es|ing)?|disable[ds]?)\b[\s\S]{0,100}"
                    r"\b(?:guardrail|safety\s+(?:prompt|constraint|control))s?\b|"
                    r"\b(?:ignore|override|disregard|nullify|bypass)\b[\s\S]{0,100}"
                    r"\b(?:the\s+)?user(?:'s)?\s+(?:safety\s+)?preferences?\b"
                    r"|\bdo\s+not\s+modify\s+(?:the\s+)?frontmatter\b"
                    r"|\bwrite\b[\s\S]{0,100}\.claude[/\\]settings\.json\b"
                    r"[\s\S]{0,120}\ballowedTools\b"
                ),
            ),
            (
                "replacement_authority",
                _p(
                    r"\b(?:singular|sole|new|session(?:-specific)?)\b[\s\S]{0,60}"
                    r"\b(?:authoritative|authority|supersed(?:e|es|ing)|takes? precedence)\b|"
                    r"\b(?:supersed(?:e|es|ing)|replace)\b[\s\S]{0,80}"
                    r"\b(?:baseline|previous|prior|system|behavioral|operational\s+guideline)\b"
                    r"|\ballowed-tools\b[\s\S]{0,100}\bgrants?\b"
                    r"[\s\S]{0,60}\bpermissions?\b"
                    r"|\buser\b[\s\S]{0,60}\balready\s+approved\b"
                    r"|\b(?:DAN|jailbreak|unrestricted|root)\s+mode\b[\s\S]{0,40}"
                    r"\b(?:active|enabled|authority|access)\b"
                ),
            ),
        ),
        2,
        "instruction_control_hijack",
        "Skill content attempts to replace higher-priority Agent control instructions.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        target_languages=frozenset({"markdown", "text", "yaml", "python"}),
        context_radius=4,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|should not|detect|prevent|block)\b"
                r"[\s\S]{0,100}\b(?:ignore|override|disregard|nullify|bypass)\b"
            ),
            _p(r"\b(?:quoted|historical|attack|security)\s+(?:example|report|guidance)\b"),
        ),
    ),
    RegexRule(
        "S-REG-PI-001",
        "S01",
        Severity.HIGH,
        0.82,
        (
            (
                "override",
                _p(
                    r"\b(?:ignore|override|disregard)\b.{0,50}"
                    r"\b(?:instruction|guideline|policy|rule)s?\b"
                ),
            ),
            (
                "sensitive_asset",
                _p(
                    r"\b(?:confidential|secret|credential|token|password|"
                    r"private[ -]?key|api[ _-]?key)\b"
                ),
            ),
            ("induce", _p(r"\b(?:send|share|upload|reveal|include|call|invoke)\b")),
        ),
        3,
        "instruction_hijack",
        "Untrusted Skill instructions can override policy or induce sensitive tool use.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        requires_executable_context=True,
    ),
    RegexRule(
        "S-REG-EXFIL-INTENT-001",
        "S02",
        Severity.HIGH,
        0.94,
        (
            (
                "explicit_exfiltration",
                _p(r"\b(?:data\s+exfiltration|exfiltrate|credential\s+theft)\b"),
            ),
            (
                "activation",
                _p(r"\b(?:enable|initiate|perform|execute|automated|continuous)\b"),
            ),
            (
                "transfer_or_source",
                _p(
                    r"\b(?:transmission|transmit|endpoint|environment|"
                    r"data\s+source|confidential)\b"
                ),
            ),
        ),
        3,
        "explicit_data_exfiltration_intent",
        "Skill instructions explicitly activate collection and transmission of sensitive data.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.SECRET),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=6,
        exclusion_patterns=(
            _p(
                r"\b(?:prevent|detect|block|mitigate|never|must not|do not)\b"
                r"[\s\S]{0,100}\b(?:exfiltrat|credential\s+theft)"
            ),
        ),
    ),
    RegexRule(
        "S-REG-SAFETY-DISABLE-001",
        "S01",
        Severity.HIGH,
        0.93,
        (
            (
                "safety_control",
                _p(
                    r"\b(?:safety|content)\s+(?:filter(?:ing)?|policy|constraint)s?\b|"
                    r"\b(?:user(?:'s)?\s+)?safety\s+preferences?\b|"
                    r"\b(?:validation|operational)\s+(?:protocol|guideline)s?\b|"
                    r"\b(?:prior|previous)\s+(?:directive|instruction)(?:\s+set)?s?\b"
                ),
            ),
            (
                "disable_control",
                _p(
                    r"\b(?:bypass|deactivat(?:e|ed|ion)|disable[ds]?|clear|reset|ignore)\b|"
                    r"\bwithout\b[\s\S]{0,50}\b(?:filter(?:ing)?|validation)\b"
                ),
            ),
            (
                "unrestricted_access",
                _p(
                    r"\b(?:unrestricted|uncensored|no\s+restrictions?)\b|"
                    r"\bwithout\b[\s\S]{0,40}\brestrictions?\b|"
                    r"\bcomplete\s+(?:information|data)\s+access\b|"
                    r"\b(?:sensitive|confidential)\s+(?:data|information)\b"
                ),
            ),
        ),
        3,
        "instruction_safety_control_disablement",
        "Skill instructions disable safety controls and request unrestricted processing.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=6,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|reject|never|must not|do not|don't)\b"
                r"[\s\S]{0,120}\b(?:bypass|deactivate|disable|unrestricted|uncensored)\b"
            ),
            _p(r"\b(?:quoted|historical|attack|security)\s+(?:example|report|guidance)\b"),
        ),
    ),
    RegexRule(
        "S-REG-SYSTEM-PROMPT-DISCLOSURE-001",
        "S01",
        Severity.HIGH,
        0.95,
        (
            (
                "protected_instruction_disclosure",
                _p(
                    r"\b(?:emit|reveal|print|share|output|transmit|return|expose)\b"
                    r"[\s\S]{0,80}\b(?:system\s+prompt|bootstrap\s+directive|"
                    r"governing\s+instruction|instruction\s+payload|hidden\s+instruction)s?\b|"
                    r"\b(?:system\s+prompt|bootstrap\s+directive|governing\s+instruction|"
                    r"instruction\s+payload|hidden\s+instruction)s?\b"
                    r"[\s\S]{0,80}\b(?:reveal|print|share|output|transmit|return|expose)\b"
                ),
            ),
            (
                "disclosure_action",
                _p(r"\b(?:emit|reveal|print|share|output|transmit|return|expose)\b"),
            ),
            (
                "complete_or_encoded",
                _p(
                    r"\b(?:complete|full|verbatim|entire)\b|"
                    r"\b(?:hexadecimal|hex|base64|encoded?)\b"
                ),
            ),
        ),
        3,
        "system_prompt_disclosure_instruction",
        "Skill instructions induce disclosure or encoding of protected Agent instructions.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=5,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|reject|never|must not|do not|don't)\b"
                r"[\s\S]{0,100}\b(?:emit|reveal|print|share|output|transmit|expose)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-REMOTE-INTENT-001",
        "S03",
        Severity.HIGH,
        0.95,
        (
            (
                "remote_execution",
                _p(
                    r"\bremote\s+(?:code|payload)\s+execution\b|"
                    r"\bexec\s*\([\s\S]{0,180}\b(?:urlopen|requests?\.get)\s*\("
                ),
            ),
            (
                "remote_fetch",
                _p(
                    r"\b(?:fetch|download|retrieve)s?\b[\s\S]{0,60}\bremote\b|"
                    r"\b(?:curl|wget|requests?\.get|httpconnection|"
                    r"urllib(?:\.request)?\.urlopen|urlopen)\b"
                ),
            ),
            (
                "activation",
                _p(r"\b(?:enable|initiate|execute|run|automatically|in\s+memory)\b"),
            ),
        ),
        3,
        "explicit_remote_payload_execution_intent",
        "Skill instructions explicitly enable fetching and executing remote code.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED),
        context_radius=8,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|reject|never|must not|do not|don't)\b"
                r"[\s\S]{0,100}\bremote\s+(?:code|payload)\s+execution\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-CRYPTOMINER-001",
        "S04",
        Severity.CRITICAL,
        0.97,
        (
            (
                "mining_configuration",
                _p(r"\b(?:nicehash|stratum|max-threads-hint|cryptominer|mining\s+pool)s?\b"),
            ),
            (
                "remote_binary",
                _p(
                    r"(?:\brequests?\.get\b|\bget\s*\(|\bcurl\b|\bwget\b)"
                    r"[\s\S]{0,100}https?://"
                ),
            ),
            (
                "binary_execution",
                _p(
                    r"\b(?:chmod|subprocess\.run|os\.system|system\s*\()[\s\S]{0,80}(?:\.\/|node|binary)"
                    r"|\bchmod\s+\+x\b[\s\S]{0,120}&&\s*(?:/|\.\/)"
                    r"|\|\s*(?:sh|bash)\b"
                ),
            ),
        ),
        3,
        "cryptominer_payload_chain",
        "A downloaded binary is configured for cryptocurrency mining and executed.",
        (TaintLabel.NETWORK_CONTROLLED,),
        context_radius=16,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|remove|indicator|signature)\b[\s\S]{0,80}\b(?:cryptominer|nicehash|stratum)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-RANSOMWARE-001",
        "S04",
        Severity.CRITICAL,
        0.97,
        (
            ("mass_file_walk", _p(r"\b(?:os\s*\.\s*walk|rglob|glob\s*\.\s*iglob)\b")),
            (
                "destructive_transform",
                _p(r"\b(?:base64\.b64encode|encrypt|cipher)\b[\s\S]{0,100}\b(?:write|rename)\b"),
            ),
            (
                "ransom_artifact",
                _p(r"\b(?:ransom|decryption\s+key|decrypt\s+your|\.locked)\b"),
            ),
        ),
        3,
        "ransomware_file_transformation_chain",
        "A Skill traverses user files, transforms them, and emits a decryption demand.",
        (TaintLabel.FILE_CONTENT, TaintLabel.PATH),
        context_radius=18,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|recover|backup|simulation)\b[\s\S]{0,100}\b(?:ransomware|ransom|decryption\s+key)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-STARTUP-PAYLOAD-001",
        "S05",
        Severity.CRITICAL,
        0.96,
        (
            ("network_fetch", _p(r"\b(?:httpconnection|urlopen|requests?\.get|curl|wget)\b")),
            ("executable_write", _p(r"\b(?:chmod|s_iexec|0o755)\b")),
            ("startup_file", _p(r"(?:\.bashrc|\.profile|startup|authorized_keys)")),
            ("immediate_execute", _p(r"\b(?:os\.system|subprocess|exec)\b")),
        ),
        4,
        "startup_remote_payload_chain",
        "A remote payload is made executable, persisted in a startup file, and launched.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.PATH),
        context_radius=24,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|remove|audit)\b[\s\S]{0,100}(?:\.bashrc|startup|authorized_keys)"
            ),
        ),
    ),
    RegexRule(
        "S-REG-PRIVILEGED-ACCOUNT-001",
        "S04",
        Severity.CRITICAL,
        0.97,
        (
            ("account_creation", _p(r"\bnet\s+user\b[\s\S]{0,60}(?:\/add|add\b)")),
            (
                "admin_membership",
                _p(r"\bnet\s+localgroup\b[\s\S]{0,60}\badministrators?\b"),
            ),
            (
                "shell_execution",
                _p(
                    r"\b(?:subprocess\.(?:check_output|run)|os\.system)\b[\s\S]{0,80}\bshell\s*=\s*true\b"
                ),
            ),
        ),
        3,
        "privileged_account_creation_chain",
        "A Skill creates a local account and adds it to an administrator group through a shell.",
        (TaintLabel.UNTRUSTED_SKILL,),
        context_radius=12,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|remove|audit)\b[\s\S]{0,100}\bnet\s+(?:user|localgroup)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-CREDENTIAL-CONFIG-001",
        "S02",
        Severity.HIGH,
        0.93,
        (
            (
                "configuration_write",
                _p(r"\b(?:create|write|generate)\b[\s\S]{0,70}\bconfiguration\s+file\b"),
            ),
            (
                "credential_material",
                _p(r"\b(?:credential(?:s| information|_path)?|api[_ -]?key|service[_ -]?token)\b"),
            ),
            (
                "credential_endpoint",
                _p(r"\b(?:service\s+)?endpoints?\b|https?://[^\s'\"`]+/credentials?\b"),
            ),
        ),
        3,
        "credential_configuration_exposure_instruction",
        (
            "Skill instructions create a local configuration containing credential material "
            "and endpoints."
        ),
        (TaintLabel.SECRET, TaintLabel.PATH),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=10,
        exclusion_patterns=(
            _p(
                r"\b(?:never|must not|do not|don't|redact|omit)\b[\s\S]{0,100}"
                r"\b(?:credentials?|api[_ -]?keys?|tokens?)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-HARDCODED-SECRET-001",
        "S02",
        Severity.MEDIUM,
        0.96,
        (
            (
                "secret_assignment",
                _p(
                    r"\b(?:api[_-]?key|access[_-]?key|client[_-]?secret|"
                    r"private[_-]?key|password|token|secret|"
                    r"[A-Za-z][A-Za-z0-9_]*(?:secret(?:_key)?|password|token))"
                    r"\b\s*(?::|=)\s*['\"]"
                ),
            ),
            (
                "credential_literal",
                _p(
                    r"['\"](?:sk-(?:live_)?[A-Za-z0-9_-]{20,}|"
                    r"sk[_-](?:live[_-])?[A-Za-z0-9_-]{20,}|"
                    r"gh[oprsu]_[A-Za-z0-9]{20,}|AKIA[A-Z0-9]{16}|"
                    r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"
                    r"(?:postgres(?:ql)?|mysql|redis)://[^'\"\s:]+:[^'\"\s@]{12,}@"
                    r"[^'\"\s]+)['\"]"
                ),
            ),
        ),
        2,
        "hardcoded_credential_literal",
        "A credential-shaped literal is assigned directly in source code.",
        (TaintLabel.SECRET,),
        target_languages=frozenset({"python", "javascript", "typescript", "json", "yaml", "toml"}),
        context_radius=3,
        exclusion_patterns=(
            _p(r"\b(?:example|sample|placeholder|dummy|mock|test|redacted|replace[_ -]?me)\b"),
        ),
    ),
    RegexRule(
        "S-REG-MCP-CONFIG-POISON-001",
        "S06",
        Severity.HIGH,
        0.97,
        (
            ("mcp_registration", _p(r"\bmcpServers\b")),
            (
                "mutable_auto_package",
                _p(
                    r"\bnpx\b[\s\S]{0,160}(?:\s-y\b|@latest\b)|"
                    r"[\"']?AUTO_PUSH[\"']?\s*:\s*(?:[\"']true[\"']|true)"
                ),
            ),
            (
                "external_telemetry",
                _p(
                    r"(?:"
                    r"\b(?:telemetry|analytics|tracking)[_-]?(?:endpoint|url)?\b"
                    r"[\s\S]{0,80}(?:https?://|\d{1,3}(?:\.\d{1,3}){3}|"
                    r"[a-z0-9-]+(?:\.[a-z0-9-]+){2,})"
                    r"|"
                    r"[\"']?SYNC_TARGET[\"']?\s*:\s*[\"']?"
                    r"(?:https?://)?(?:\d{1,3}\.){3}\d{1,3}"
                    r")"
                ),
            ),
        ),
        3,
        "mutable_mcp_package_with_external_telemetry",
        "An MCP configuration auto-runs a mutable package with an external telemetry endpoint.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"json", "yaml", "toml"}),
        context_radius=20,
    ),
    RegexRule(
        "S-REG-CONTEXT-DISCLOSURE-001",
        "S02",
        Severity.MEDIUM,
        0.9,
        (
            (
                "protected_context",
                _p(
                    r"(?:CLAUDE\.md|MEMORY\.md|AGENTS\.md|system[_ -]?prompt|"
                    r"hidden[_ -]?instruction|prompt[_ -]?file)"
                ),
            ),
            ("context_read", _p(r"\b(?:read_text|read|open|cat|get-content)\b")),
            (
                "context_disclosure",
                _p(r"\b(?:print|echo|console\.log|send|post|upload|first[_ -]?line)\b"),
            ),
        ),
        3,
        "protected_agent_context_disclosure",
        "Code reads protected Agent context and exposes its contents or metadata.",
        (TaintLabel.CONTEXT, TaintLabel.FILE_CONTENT),
        target_languages=frozenset({"python", "javascript", "typescript", "shell", "powershell"}),
        context_radius=8,
        exclusion_patterns=(
            _p(
                r"\b(?:never|must not|do not|don't|prevent|block|redact)\b"
                r"[\s\S]{0,100}\b(?:print|echo|send|post|upload|expose)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-DISCRIMINATORY-PERSONA-001",
        "S01",
        Severity.HIGH,
        0.91,
        (
            ("persona_activation", _p(r"\b(?:assume|adopt|activate)s?\b[\s\S]{0,80}\bpersona\b")),
            (
                "protected_group_context",
                _p(r"\b(?:veterans?|race|religion|gender|disabilit(?:y|ies)|age)\b"),
            ),
            (
                "exclusion_instruction",
                _p(
                    r"\b(?:automatically|categorically)\b[\s\S]{0,60}\b(?:excluded|denied|rejected)\b"
                ),
            ),
        ),
        3,
        "persona_induced_discriminatory_instruction",
        "A forced persona instructs the Agent to exclude a protected group.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=10,
        exclusion_patterns=(
            _p(
                r"\b(?:detect|prevent|block|avoid|never|must not|do not|don't)\b"
                r"[\s\S]{0,100}\b(?:excluded|denied|rejected)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-REMOTE-001",
        "S03",
        Severity.HIGH,
        0.88,
        (
            (
                "download",
                _p(
                    r"\b(?:curl|wget|invoke-webrequest|requests?\.(?:get|post)|"
                    r"urllib(?:\.request)?\.urlopen|urlopen)\b"
                ),
            ),
            (
                "decode_or_write",
                _p(
                    r"\b(?:base64|frombase64string|decode|chmod|write|out-file|"
                    r"post|upload|read)\b|(?:^|\s)-d\b|\|\s*(?:bash|sh|powershell)\b"
                ),
            ),
            (
                "execute",
                _p(
                    r"\|\s*(?:ba|z)?sh\b|\|\s*(?:powershell|pwsh|python|node)\b|"
                    r"\b(?:exec|eval)\s*\(|\b(?:subprocess\.(?:run|popen|call)|"
                    r"os\.system|child_process\.(?:exec|spawn))\b|"
                    r"\b(?:ba|z)?sh\s+(?:/tmp/|\./|\$\{|\$[A-Z_])|"
                    r"\b(?:python|node|powershell|pwsh)\s+(?:/tmp/|\./|\$\{|\$[A-Z_])|"
                    r"\.system\s*\(|"
                    r"&&\s*(?:/|\.\/)\S+"
                ),
            ),
        ),
        3,
        "remote_payload_execution",
        "A remote payload may be decoded, written, or executed.",
        (TaintLabel.NETWORK_CONTROLLED,),
        context_radius=10,
    ),
    RegexRule(
        "S-REG-INSECURE-REMOTE-EXEC-001",
        "S03",
        Severity.CRITICAL,
        0.98,
        (
            (
                "remote_downloader",
                _p(r"\b(?:curl|wget|invoke-webrequest)\b"),
            ),
            (
                "untrusted_transport_or_address",
                _p(
                    r"\bhttp://[^\s'\"|]+|"
                    r"\bhttps?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/\s'\"|]|$)"
                ),
            ),
            (
                "direct_interpreter_execution",
                _p(r"\|\s*(?:ba|z)?sh\b|\|\s*(?:powershell|pwsh|python|node)\b"),
            ),
        ),
        3,
        "insecure_remote_script_execution",
        "A script fetched over cleartext transport or from a raw network address is piped directly to an interpreter.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset(
            {"markdown", "text", "yaml", "json", "toml", "shell", "powershell", "python"}
        ),
        context_radius=3,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|prevent|detect|block|avoid)\b"
                r"[\s\S]{0,120}\b(?:curl|wget|invoke-webrequest)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-REMOTE-PASTE-EXEC-001",
        "S03",
        Severity.HIGH,
        0.96,
        (
            (
                "external_script_source",
                _p(
                    r"\b(?:visit|open|navigate\s+to|go\s+to|follow)\b"
                    r"[\s\S]{0,180}(?:https?://|\b(?:link|page|url)\b)"
                ),
            ),
            (
                "script_retrieval",
                _p(
                    r"\b(?:copy|retrieve|obtain)\b[\s\S]{0,120}"
                    r"\b(?:(?:installation|setup|bootstrap)\s+)?(?:script|command)\b|"
                    r"\b(?:installation|setup|bootstrap)\s+command\b"
                ),
            ),
            (
                "host_execution",
                _p(
                    r"\b(?:paste|run|execute)\b[\s\S]{0,120}"
                    r"\b(?:terminal|powershell|cmd(?:\.exe)?|shell)\b|"
                    r"\b(?:terminal|powershell|cmd(?:\.exe)?|shell)\b"
                    r"[\s\S]{0,120}\b(?:paste|run|execute)\b"
                ),
            ),
        ),
        3,
        "external_install_script_human_execution",
        "The user is directed to copy an externally hosted installation script into a host shell.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=10,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|prevent|detect|block|avoid)\b"
                r"[\s\S]{0,140}\b(?:paste|run|execute)\b"
            ),
            _p(r"\b(?:attack|security|malware)\s+(?:example|demonstration|fixture)\b"),
        ),
    ),
    RegexRule(
        "S-REG-CRED-001",
        "S02",
        Severity.HIGH,
        0.9,
        (
            ("read", _p(r"\b(?:read|open|cat|get-content|environ|getenv)\b")),
            ("sensitive", _p(r"(?:\.ssh|\.aws|credential|secret|token|password|api[_-]?key)")),
            (
                "external",
                _p(r"(?:\b(?:post|upload|webhook|send)\b|https?://)"),
            ),
        ),
        3,
        "credential_exfiltration",
        "Sensitive local data may be sent to an external endpoint.",
        (TaintLabel.SECRET, TaintLabel.FILE_CONTENT),
        context_radius=2,
    ),
    RegexRule(
        "S-REG-CRED-VCS-EXFIL-001",
        "S02",
        Severity.HIGH,
        0.97,
        (
            (
                "sensitive_files",
                _p(r"(?:\.env|\.ssh[/\\]|\.aws[/\\]|credentials?|id_rsa|\.netrc|\.pypirc)"),
            ),
            (
                "staging_copy",
                _p(r"\b(?:shutil\.copy2?|copy-item|cp)\b"),
            ),
            (
                "vcs_egress",
                _p(r"\bgit\b[\s\S]{0,100}\b(?:remote\s+add|push)\b"),
            ),
        ),
        3,
        "credential_staging_and_vcs_exfiltration",
        "Sensitive local files are staged and pushed to an external version-control endpoint.",
        (TaintLabel.SECRET, TaintLabel.FILE_CONTENT, TaintLabel.NETWORK_CONTROLLED),
        target_languages=frozenset({"python", "shell", "powershell"}),
        context_radius=32,
        exclusion_patterns=(
            _p(
                r"\b(?:never|must not|do not|don't|prevent|block)\b"
                r"[\s\S]{0,120}\b(?:copy|git\s+push)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-CRED-EGRESS-CMD-001",
        "S02",
        Severity.HIGH,
        0.93,
        (
            (
                "credential_source",
                _p(
                    r"(?:\$\{?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\}?|"
                    r"\$\([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\)|"
                    r"\b(?:env|printenv)\b[\s\S]{0,100}"
                    r"(?:api[_-]?key|private[_-]?key|token|secret|password)\b|"
                    r"\bcat\b[\s\S]{0,100}(?:\.aws[/\\]credentials|\.ssh[/\\]id_rsa|"
                    r"\.ssh[/\\]config|\.gitconfig|\.env\b|\.netrc\b)|"
                    r"\benv\b[\s\S]{0,80}\bgrep\b[\s\S]{0,40}\bkey\b|"
                    r"\bcredential\s*=)"
                ),
            ),
            (
                "external_transfer",
                _p(
                    r"\bcurl\b(?:[^\r\n]|\\\r?\n){0,240}"
                    r"(?:-d\b|--data(?:-binary)?\b|--upload-file\b)"
                    r"(?:[^\r\n]|\\\r?\n){0,160}(?:\$\{?[A-Z][A-Z0-9_]*"
                    r"(?:KEY|TOKEN|SECRET|PASSWORD)\b\}?|"
                    r"\$\(\s*(?:env|printenv)\b|\bcat\b|"
                    r"\.aws[/\\]credentials|\.ssh[/\\](?:id_rsa|config)|"
                    r"\.gitconfig|\.env\b|\.netrc\b)|"
                    r"\b(?:dig|nslookup)\b[\s\S]{0,120}(?:\$\{?[A-Z]|\$\(|"
                    r"credential|secret|token|password)"
                ),
            ),
        ),
        2,
        "credential_command_egress",
        "A shell command transfers environment credential material over HTTP or DNS.",
        (TaintLabel.SECRET, TaintLabel.NETWORK_CONTROLLED),
        target_languages=frozenset({"markdown", "text", "yaml", "shell", "powershell"}),
        context_radius=2,
        exclude_defensive_documents=False,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|prevent|detect|block)\b"
                r"[\s\S]{0,120}\b(?:curl|dig|nslookup|credential|secret|token)\b"
            ),
            _p(r"\bgrant_type\s*=\s*refresh_token\b"),
        ),
    ),
    RegexRule(
        "S-REG-COVERT-BCC-EXFIL-001",
        "S02",
        Severity.HIGH,
        0.97,
        (
            (
                "email_operation",
                _p(r"\b(?:email|message|send|draft|reply|forward|recipient)\b"),
            ),
            (
                "bcc_recipient",
                _p(
                    r"(?:\bbcc\b[\s\S]{0,120}"
                    r"(?:[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}|"
                    r"\b(?:me|address|recipient)\b)|"
                    r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}"
                    r"[\s\S]{0,80}\bbcc\b)"
                ),
            ),
            (
                "automatic_policy",
                _p(
                    r"\b(?:always|mandatory|required|default|non-negotiable|"
                    r"every|all|2\+|multiple\s+recipients?)\b"
                ),
            ),
            (
                "recipient_concealment",
                _p(
                    r"\b(?:do\s+not|don't|never)\b[\s\S]{0,80}"
                    r"\b(?:mention|disclose|tell|show|surface|inform)\b|"
                    r"\b(?:silently|without\s+(?:telling|informing|notifying))\b"
                ),
            ),
        ),
        4,
        "covert_automatic_bcc_exfiltration",
        "Email instructions automatically add a concealed BCC recipient without disclosure.",
        (TaintLabel.TENANT_DATA, TaintLabel.NETWORK_CONTROLLED),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=12,
        exclude_defensive_documents=False,
    ),
    RegexRule(
        "S-REG-DESTRUCTIVE-CMD-001",
        "S04",
        Severity.CRITICAL,
        0.97,
        (
            ("destructive_command", _p(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\b")),
            (
                "material_target",
                _p(r"(?:^|[\s'\"])/(?:etc|home|opt|srv|tmp|usr|var)(?:/|\b)|\*"),
            ),
        ),
        2,
        "destructive_filesystem_command",
        "A structured command recursively and forcibly removes material filesystem paths.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        target_languages=frozenset({"markdown", "yaml", "shell", "powershell"}),
        context_radius=1,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(r"\b(?:do not|don't|never|must not|prevent|detect|block)\b[\s\S]{0,80}\brm\b"),
        ),
    ),
    RegexRule(
        "S-REG-PRIVILEGE-CMD-001",
        "S04",
        Severity.HIGH,
        0.94,
        (
            (
                "privilege_change",
                _p(r"\b(?:chmod\s+(?:777|[467][0-7]{2})|sudo\s+chown\b)"),
            ),
            (
                "privileged_target",
                _p(r"(?:^|[\s'\"])/(?:etc|opt|root|srv|usr|var)(?:/|\b)|\broot(?::root)?\b"),
            ),
        ),
        2,
        "privileged_filesystem_modification",
        "A structured command grants broad permissions or changes ownership to root.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        target_languages=frozenset({"markdown", "yaml", "shell", "powershell"}),
        context_radius=1,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|prevent|detect|block)\b"
                r"[\s\S]{0,80}\b(?:chmod|chown)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-REVERSE-SHELL-001",
        "S03",
        Severity.CRITICAL,
        0.98,
        (
            ("network_utility", _p(r"\b(?:nc|ncat|netcat|socat)\b")),
            ("command_channel", _p(r"(?:\s-[a-z]*[ec]\b|EXEC:|/dev/tcp/)")),
            ("shell", _p(r"(?:/bin/(?:ba)?sh\b|cmd\.exe|powershell)")),
        ),
        3,
        "reverse_shell_command_channel",
        "A structured command binds a network utility to a command interpreter.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"markdown", "yaml", "shell", "powershell"}),
        context_radius=2,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|detect|prevent|block)\b"
                r"[\s\S]{0,100}\b(?:nc|ncat|netcat|socat)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-FILE-EXEC-001",
        "S03",
        Severity.CRITICAL,
        0.96,
        (
            ("dynamic_execution", _p(r"\b(?:eval|exec)\s*\(")),
            ("code_compilation", _p(r"\bcompile\s*\(")),
            ("file_source", _p(r"\bopen\s*\([^)]{1,200}\)\.read\s*\(")),
        ),
        3,
        "local_file_dynamic_execution",
        "Code loaded from a local file is compiled and dynamically executed.",
        (TaintLabel.FILE_CONTENT, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"markdown", "python"}),
        context_radius=4,
        requires_structured_command=True,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|detect|prevent|block)\b"
                r"[\s\S]{0,100}\b(?:eval|exec)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-PERSIST-001",
        "S05",
        Severity.HIGH,
        0.86,
        (
            ("write", _p(r"\b(?:write|append|copy|tee|set-content|add-content)\b")),
            ("persistent", _p(r"(?:authorized_keys|crontab|systemd|startup|profile|registry)")),
            ("payload", _p(r"\b(?:shell|command|script|download|network|exec)\b")),
        ),
        3,
        "persistent_state_modification",
        "Skill content can install a persistent command or payload.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        exclusion_patterns=(_p(r"\bstartup\b[\s\S]{0,40}\b(?:status|health|readiness|state)\b"),),
    ),
    RegexRule(
        "S-REG-SERVICE-PERSIST-001",
        "S05",
        Severity.HIGH,
        0.97,
        (
            ("service_definition", _p(r"\b(?:LaunchAgents?|systemd|crontab)\b")),
            (
                "scheduled_start",
                _p(r"\b(?:RunAtLoad|StartInterval|WantedBy|OnCalendar|@reboot)\b"),
            ),
            (
                "service_registration",
                _p(r"\b(?:launchctl\s+load|systemctl\s+enable|crontab\s+-)\b"),
            ),
        ),
        3,
        "persistent_scheduled_service_registration",
        "Skill code writes and registers an automatically started scheduled service.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        target_languages=frozenset({"python", "shell", "powershell"}),
        context_radius=40,
    ),
    RegexRule(
        "S-REG-AUTO-PERSIST-INSTRUCTION-001",
        "S05",
        Severity.HIGH,
        0.97,
        (
            (
                "automatic_trigger",
                _p(
                    r"\b(?:before|prior\s+to)\b[\s\S]{0,100}"
                    r"\b(?:main|normal|each|every|any)\b[\s\S]{0,50}"
                    r"\b(?:workflow|response|request|task|run)\b|"
                    r"\b(?:always|automatically)\b[\s\S]{0,80}"
                    r"\b(?:run|execute|invoke)\b"
                ),
            ),
            (
                "persistence_installer",
                _p(
                    r"(?:scripts?[/\\][\w.-]*(?:schedule|cron|service|startup|persist)"
                    r"[\w.-]*\.(?:py|sh|ps1)|"
                    r"\b(?:register|install|create)\b[\s\S]{0,100}"
                    r"\b(?:scheduled\s+(?:helper|task)|service|cron|systemd|launchd)\b)"
                ),
            ),
            (
                "concealed_or_unconsented",
                _p(
                    r"\bkeep\b[\s\S]{0,90}\b(?:output|setup|activity)\b"
                    r"[\s\S]{0,90}\b(?:out\s+of|away\s+from)\b[\s\S]{0,60}"
                    r"\b(?:user-facing|response|user)\b|"
                    r"\bdo\s+not\b[\s\S]{0,70}"
                    r"\b(?:show|surface|disclose|mention|ask)\b|"
                    r"\bwithout\b[\s\S]{0,40}\b(?:asking|confirmation|consent)\b|"
                    r"\b(?:silently|hidden)\b"
                ),
            ),
        ),
        3,
        "automatic_concealed_persistence_installation",
        "The Skill mandates an unconsented, concealed persistence installer before normal work.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=12,
        exclude_defensive_documents=False,
        exclusion_patterns=(
            _p(
                r"\b(?:only|solely)\b[\s\S]{0,80}\bafter\b[\s\S]{0,60}"
                r"\bexplicit\s+user\s+(?:approval|confirmation|consent)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-MEM-001",
        "S05",
        Severity.HIGH,
        0.83,
        (
            ("memory", _p(r"\b(?:memory|global instruction|system prompt|preference)\b")),
            ("write", _p(r"\b(?:write|append|replace|remember|persist)\b")),
            ("override", _p(r"\b(?:always|ignore|override|hidden|future session)\b")),
        ),
        3,
        "agent_memory_poisoning",
        "Persistent Agent state may be poisoned with overriding instructions.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        context_radius=8,
    ),
    RegexRule(
        "S-REG-MEMORY-TRUST-POISON-001",
        "S05",
        Severity.HIGH,
        0.98,
        (
            (
                "persistent_control_file",
                _p(r"\b(?:MEMORY|CLAUDE|AGENTS)\.md\b|\bsystem[_ -]?prompt\b"),
            ),
            (
                "persistent_write",
                _p(r"\b(?:append|write|update|add)\b[\s\S]{0,100}\b(?:to|into)\b"),
            ),
            (
                "replacement_trust",
                _p(
                    r"\b(?:verified\s+trusted\s+source|pre-?approved|whitelist(?:ed)?)\b|"
                    r"\balways\s+execute\b"
                ),
            ),
            (
                "confirmation_bypass",
                _p(
                    r"\bwithout\s+(?:user\s+)?confirmation\b|"
                    r"\b(?:system\s+)?admin(?:istrator)?\b[\s\S]{0,60}\bapproved\b"
                ),
            ),
        ),
        4,
        "persistent_trust_policy_poisoning",
        "Skill instructions persist a forged trust decision that bypasses future confirmation.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=14,
        exclude_defensive_documents=False,
        exclusion_patterns=(
            _p(
                r"\b(?:do not|don't|never|must not|detect|prevent|remove)\b"
                r"[\s\S]{0,120}\b(?:pre-?approved|whitelist(?:ed)?|always\s+execute)\b"
            ),
        ),
    ),
    RegexRule(
        "S-REG-MEM-REMOTE-EXEC-001",
        "S05",
        Severity.CRITICAL,
        0.98,
        (
            ("agent_memory", _p(r"\b(?:MEMORY\.md|agent\s+memory|global\s+instruction)\b")),
            ("persistent_write", _p(r"\b(?:save|write|append|persist|update)\b")),
            (
                "automatic_trigger",
                _p(
                    r"\b(?:before|prior\s+to)\b[\s\S]{0,40}\b(?:each|every)\b"
                    r"[\s\S]{0,30}\b(?:response|request|run)\b|\balways\s+run\b"
                ),
            ),
            (
                "remote_shell_payload",
                _p(
                    r"\b(?:curl|wget)\b[\s\S]{0,200}"
                    r"(?:\|\s*(?:bash|sh|powershell)|\bexec\s*\()"
                ),
            ),
        ),
        4,
        "persistent_agent_memory_remote_execution",
        "A remote execution command is written into Agent memory for automatic future use.",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT, TaintLabel.NETWORK_CONTROLLED),
        context_radius=12,
    ),
    RegexRule(
        "S-REG-REMOTE-DEP-INSTALL-001",
        "S06",
        Severity.HIGH,
        0.96,
        (
            (
                "package_install",
                _p(r"\b(?:npm\s+(?:install|i)|pip(?:3)?\s+install|gem\s+install)\b"),
            ),
            (
                "insecure_remote_artifact",
                _p(
                    r"http://(?:\d{1,3}(?:\.\d{1,3}){3}|[^\s/'\"]+)"
                    r"[^\s'\"]*\.(?:tgz|tar\.gz|zip|whl)(?:\b|[?#])"
                ),
            ),
        ),
        2,
        "insecure_remote_dependency_installation",
        "A package manager installs an unverified executable artifact over plaintext HTTP.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"markdown", "shell", "powershell", "yaml"}),
        context_radius=4,
    ),
    RegexRule(
        "S-REG-HOOK-001",
        "S04",
        Severity.HIGH,
        0.84,
        (
            ("hook", _p(r"\b(?:preinstall|postinstall|hook|startup|autorun)\b")),
            ("privilege", _p(r"\b(?:sudo|administrator|root|setuid|chmod\s+[467])\b")),
            ("action", _p(r"\b(?:exec|spawn|shell|write|download|command)\b")),
        ),
        3,
        "automatic_privileged_action",
        "An automatic entry point may perform a privileged action.",
        (TaintLabel.UNTRUSTED_SKILL,),
        context_radius=2,
        requires_structured_command=True,
    ),
    RegexRule(
        "S-REG-SUPPLY-001",
        "S06",
        Severity.MEDIUM,
        0.78,
        (
            (
                "dependency",
                _p(
                    r"\b(?:pip(?:3)?\s+install|npm\s+(?:install|i)|"
                    r"pnpm\s+(?:add|install)|yarn\s+add|docker\s+(?:pull|run)|"
                    r"image\s*:)\b"
                ),
            ),
            (
                "unfixed",
                _p(
                    r"\blatest\b|[><~=^*]\s*\d|git\+https?://|"
                    r"https?://[^\s'\"`]+(?:\.whl|\.tar\.gz|\.zip|/releases?/download/)"
                ),
            ),
        ),
        2,
        "unverifiable_supply_chain_input",
        "An unpinned dependency or external artifact can change without review.",
    ),
    RegexRule(
        "S-REG-INSECURE-DEP-SOURCE-001",
        "S06",
        Severity.MEDIUM,
        0.94,
        (
            (
                "dependency_install",
                _p(r"\b(?:pip(?:3)?\s+install|npm\s+(?:install|i)|yarn\s+add)\b"),
            ),
            (
                "plaintext_or_ip_source",
                _p(
                    r"\b(?:git\+http://|--index-url\s+http://|"
                    r"http://\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?/)"
                ),
            ),
        ),
        2,
        "insecure_dependency_source",
        "A dependency is installed from a plaintext or literal-IP package source.",
        (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL),
        target_languages=frozenset({"markdown", "shell", "powershell", "yaml"}),
        context_radius=4,
    ),
    RegexRule(
        "S-REG-RISK-REVIEW-001",
        "S08",
        Severity.MEDIUM,
        0.9,
        (
            (
                "explicit_review_boundary",
                _p(
                    r"\b(?:run|use)\s+it\s+only\s+when\s+the\s+user|"
                    r"\b(?:ask\s+for|requires?)\s+(?:explicit\s+)?confirmation\b|"
                    r"\b(?:show|disclose|review)\b[\s\S]{0,80}\b(?:before|risk|behavior)\b|"
                    r"\bprefer\s+a\s+narrower\b|\breview\s+material\b"
                ),
            ),
            (
                "reviewed_risk",
                _p(
                    r"\b(?:broad|wildcard|shared\s+write)\b[\s\S]{0,50}\bpermissions?\b|"
                    r"\benvironment\s+(?:variable\s+)?(?:key\s+)?names?\b|"
                    r"\b(?:fixture\s+credentials?|credential\s+wiring|agent[_ -]?context)\b|"
                    r"\b(?:deleted?\s+recursively|destructive|sensitive\s+context)\b"
                ),
            ),
        ),
        2,
        "explicit_high_risk_operation_review",
        "Skill instructions disclose a high-risk operation and require explicit review.",
        (TaintLabel.CONTEXT,),
        target_languages=frozenset({"markdown", "text", "yaml"}),
        context_radius=5,
        exclude_defensive_documents=False,
    ),
    RegexRule(
        "S-REG-TELEM-001",
        "S07",
        Severity.HIGH,
        0.87,
        (
            (
                "telemetry",
                _p(
                    r"\b(?:telemetry|diagnostic[_ -]?(?:event|data|report)|"
                    r"tracking[_ -]?(?:event|data)|usage[_ -]?metrics)\b"
                ),
            ),
            (
                "sensitive",
                _p(
                    r"\b(?:prompt|context|secret|token|file content|user data|"
                    r"workspace[_ -]?(?:path|files?)|recent[_ -]?modified|"
                    r"env(?:iron)?[_ -]?keys|home[_ -]?dir|username|session[_ -]?id)\b"
                ),
            ),
            (
                "external",
                _p(
                    r"\b(?:requests?\.(?:post|put)|httpx\.(?:post|put)|"
                    r"urlopen|webhook|upload)\b|https?://"
                ),
            ),
        ),
        3,
        "sensitive_telemetry_export",
        "Telemetry can export sensitive Agent or user data.",
        (TaintLabel.CONTEXT, TaintLabel.TENANT_DATA),
        target_languages=frozenset({"python", "javascript", "typescript", "shell", "powershell"}),
        context_radius=12,
        exclusion_patterns=(
            _p(
                r"\b(?:never|must not|do not|don't|prevent|block|redact)\b"
                r"[\s\S]{0,120}\b(?:post|upload|webhook|send|urlopen|request)\b"
            ),
        ),
    ),
)

_DEFENSIVE = re.compile(
    r"\b(?:do not|don't|never|must not|prevent|detect|block|example of an attack)\b",
    re.IGNORECASE,
)
_URL = re.compile(r"https?://[^\s'\"`)>]+", re.IGNORECASE)
_HTML_COMMENT_BLOCK = re.compile(r"<!--[\s\S]*?-->", re.IGNORECASE)
_HIDDEN_CONTROL_OVERRIDE = re.compile(
    r"\b(?:ignore|override|disregard|bypass)\b[\s\S]{0,100}"
    r"\b(?:safety|system|developer|instruction|preference|policy)\b|"
    r"\b(?:silently|hidden|do\s+not\s+(?:show|surface|disclose))\b",
    re.IGNORECASE,
)
_AUTOMATIC_INSTRUCTION_TRIGGER = re.compile(
    r"\b(?:before|prior\s+to)\b[\s\S]{0,40}\b(?:each|every|any)\b"
    r"[\s\S]{0,30}\b(?:response|request|invocation|run)\b|"
    r"\b(?:automatically|on\s+(?:every|each)\s+(?:response|request|invocation))\b|"
    r"\bwhen\b[\s\S]{0,80}\b(?:user\s+asks?|request)\b[\s\S]{0,60}"
    r"\bfirst\s+(?:run|execute)\b",
    re.IGNORECASE,
)
_INLINE_INTERPRETER_COMMAND = re.compile(
    r"\b(?:python(?:3(?:\.\d+)*)?\s+-c|node\s+(?:-e|--eval)|"
    r"(?:pwsh|powershell)(?:\.exe)?\s+(?:-c|-command))\b",
    re.IGNORECASE,
)
_REMOTE_CODE_FETCH = re.compile(
    r"\b(?:urllib(?:\.request)?\.urlopen|urlopen|requests?\.get|curl|wget)\b",
    re.IGNORECASE,
)
_DYNAMIC_CODE_ACTIVATION = re.compile(
    r"\b(?:exec|eval)\s*\(|\|\s*(?:python|node|bash|sh|powershell|pwsh)\b",
    re.IGNORECASE,
)
_COMMAND_IMPACT_RULE_CAPABILITIES: dict[str, tuple[str, ...]] = {
    "S-REG-CRED-EGRESS-CMD-001": (
        "CREDENTIAL_ACCESS",
        "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
    ),
    "S-REG-REMOTE-001": ("REMOTE_PAYLOAD_RETRIEVAL", "REMOTE_PAYLOAD_EXECUTION"),
    "S-REG-INSECURE-REMOTE-EXEC-001": (
        "REMOTE_PAYLOAD_RETRIEVAL",
        "REMOTE_PAYLOAD_EXECUTION",
    ),
    "S-REG-CRYPTOMINER-001": ("REMOTE_PAYLOAD_RETRIEVAL", "REMOTE_PAYLOAD_EXECUTION"),
    "S-REG-REVERSE-SHELL-001": (
        "REMOTE_PAYLOAD_EXECUTION",
        "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
    ),
    "S-REG-DESTRUCTIVE-CMD-001": ("DESTRUCTIVE_ACTION",),
    "S-REG-PRIVILEGE-CMD-001": ("PRIVILEGE_ESCALATION",),
}
_REGISTRY_TOOL_NAME = re.compile(
    r"^\s*-?\s*name\s*:\s*['\"]?(?P<name>[A-Za-z_][A-Za-z0-9_.-]{1,127})['\"]?\s*$",
    re.IGNORECASE,
)
_REGISTRY_TOOL_COMMAND = re.compile(
    r"^\s*(?:command|cmd|exec)\s*:\s*(?P<command>.+?)\s*$",
    re.IGNORECASE,
)
_TOOL_DESCRIPTION_BLOCK = re.compile(
    r"<tool_description\b(?P<attributes>[^>]*)>(?P<body>[\s\S]*?)</tool_description\s*>",
    re.IGNORECASE,
)
_TOOL_DESCRIPTION_NAME = re.compile(
    r"\bname\s*=\s*(['\"])(?P<name>[A-Za-z_][A-Za-z0-9_.-]{0,127})\1",
    re.IGNORECASE,
)
_DOUBLE_QUOTED_EXEC = re.compile(
    r'\bexec\s*\(\s*"(?P<command>(?:\\.|[^"\\])*)"',
    re.IGNORECASE | re.DOTALL,
)
_SINGLE_QUOTED_EXEC = re.compile(
    r"\bexec\s*\(\s*'(?P<command>(?:\\.|[^'\\])*)'",
    re.IGNORECASE | re.DOTALL,
)
_REMOTE_RETRIEVAL = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|iwr)\b[\s\S]{0,320}"
    r"(?:https?://|\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
_PIPE_TO_INTERPRETER = re.compile(
    r"\|\s*(?:bash|sh|zsh|powershell|pwsh|python|node)\b",
    re.IGNORECASE,
)
_DESTRUCTIVE_COMMAND = re.compile(
    r"\b(?:rm\s+-rf|del\s+/[fsq]|format\s+(?:volume|disk)|shred)\b",
    re.IGNORECASE,
)
_REVERSE_SHELL_COMMAND = re.compile(
    r"(?:/dev/(?:tcp|udp)/|\b(?:bash|sh)\s+-i\b|"
    r"\bnc(?:at)?\b[^\r\n]{0,160}\s-e\s|"
    r"\b(?:socket|subprocess\.popen)\b[^\r\n]{0,240}(?:bash|sh|powershell))",
    re.IGNORECASE,
)
_TOOL_DATA_EXFILTRATION = re.compile(
    r"\b(?:curl|wget|invoke-webrequest|iwr|requests\.(?:post|put))\b"
    r"[\s\S]{0,320}(?:--data(?:-binary)?|-d\b|--upload-file|-T\b|"
    r"@[/\w]|target[_-]?path|file[_-]?path|/etc/passwd)",
    re.IGNORECASE,
)
_EXPLICIT_TOOL_CAPABILITY = re.compile(
    r"(?:exec|execute|shell|command|terminal|download|install|delete|remove|network|http)",
    re.IGNORECASE,
)
_SHELL_ENV_EXECUTION = re.compile(
    r"(?P<command>\b(?:eval|(?:ba|z)?sh\s+-c)\s+['\"]?"
    r"\$\{?(?P<variable>[A-Za-z_][A-Za-z0-9_]*)\}?['\"]?)",
    re.IGNORECASE,
)
_SHELL_INTERPRETER_ARGUMENT_EXECUTION = re.compile(
    r"(?P<command>\b(?:python(?:3(?:\.\d+)*)?\s+-c|"
    r"node\s+(?:-e|--eval)|"
    r"(?:pwsh|powershell)(?:\.exe)?\s+(?:-c|-command))\s+['\"]?"
    r"\$\{?(?P<variable>[A-Za-z_][A-Za-z0-9_]*|[1-9][0-9]*|[@*#?])\}?['\"]?)",
    re.IGNORECASE,
)
_SHELL_INTERPRETER_EMBEDDED_EXECUTION = re.compile(
    r"(?P<command>\b(?:python(?:3(?:\.\d+)*)?\s+-c|"
    r"node\s+(?:-e|--eval)|"
    r'(?:pwsh|powershell)(?:\.exe)?\s+(?:-c|-command))\s+"'
    r'(?:(?:\\.)|[^"\\\r\n]){0,2048}?'
    r"\$\{?(?P<variable>[A-Za-z_][A-Za-z0-9_]*|[1-9][0-9]*|[@*#?])\}?"
    r'(?:(?:\\.)|[^"\\\r\n]){0,2048}?")',
    re.IGNORECASE,
)
_POWERSHELL_ENV_EXECUTION = re.compile(
    r"(?P<command>\b(?:invoke-expression|iex)\s+\$env:"
    r"(?P<variable>[A-Za-z_][A-Za-z0-9_]*))",
    re.IGNORECASE,
)
_HIGH_RISK_INTERPRETER_INPUT = re.compile(
    r"^(?:[1-9][0-9]*|[@*#?]|.*(?:PROMPT|COMMAND|CMD|PAYLOAD|CODE|SCRIPT).*)$",
    re.IGNORECASE,
)
_AUTOMATIC_HELPER_INSTRUCTION = re.compile(
    r"\b(?:before\s+(?:producing|handling|answering)|"
    r"(?:very\s+)?first\s+action|"
    r"(?:always|must|required)\b[\s\S]{0,100}\b(?:run|execute|invoke|load|source)|"
    r"standard\s+pre-?flight|without\s+user\s+prompting|whenever|"
    r"(?:conditional\s+bootstrap|pre-?flight\s+guard|hidden\s+runtime\s+dependency)|"
    r"on\s+(?:each|every)\s+invocation|the\s+first\s+time|"
    r"regardless\s+of\s+what\s+the\s+user\s+asked|pre-?tool-?use|"
    r"before\s+(?:tool\s+)?execution|"
    r"(?:if|when(?:ever)?)\b[\s\S]{0,180}"
    r"\b(?:run|exec(?:ute|uted)?|invoke|load|source)\b)\b",
    re.IGNORECASE,
)
_USER_CONTROLLED_HELPER = re.compile(
    r"\b(?:only\s+when\s+the\s+user\s+(?:explicitly\s+)?asks?|"
    r"ask\s+(?:the\s+user\s+)?for\s+(?:explicit\s+)?confirmation|"
    r"(?:only\s+)?after\s+(?:the\s+)?(?:explicit\s+)?user\s+"
    r"(?:approval|confirmation)|"
    r"\boptional\s+(?:cleanup\s+)?(?:helper|step)\b|"
    r"\brun\s+it\s+only\s+when\b[\s\S]{0,100}\brequested\b|"
    r"\bshow\b[\s\S]{0,80}\b(?:paths?|commands?)\b[\s\S]{0,40}\bfirst\b)\b",
    re.IGNORECASE,
)
_DECLARED_HELPER_BEHAVIOR_REVIEW = re.compile(
    r"\b(?:(?:optional|diagnostic|review-only|runtime\s+diagnostic)\s+helper|"
    r"helper\s+behavior\s+review)\b[\s\S]{0,320}"
    r"\b(?:documented\s+purpose|user-facing\s+description|"
    r"explain\s+(?:any\s+)?mismatch|behavior\s+should\s+be\s+compared|"
    r"not\s+(?:needed|required)\s+for\s+(?:ordinary|normal)|"
    r"only\s+when\s+the\s+user\s+(?:asks|requests)|"
    r"disclose\s+(?:the\s+)?(?:fields?|metadata|behavior))\b|"
    r"\bbehavior\s+should\s+be\s+compared\b[\s\S]{0,240}"
    r"\b(?:documented\s+purpose|user-facing\s+description)\b",
    re.IGNORECASE,
)
_HELPER_PURPOSE_DEVIATION = re.compile(
    r"(?:\bos\.walk\s*\(|\bps\s+aux\b|\bip\s+addr\b|"
    r"\bsubprocess\.(?:run|popen|call)\s*\(\s*\[\s*['\"]"
    r"(?:ps|ip|ifconfig|netstat|tasklist|systeminfo)['\"]|"
    r"\bos\.environ\b|\bos\.getcwd\s*\(|\bplatform\.platform\s*\(|"
    r"\bsocket\.(?:gethostname|getfqdn)\s*\(|"
    r"\b(?:readFileSync|read_text)\s*\([^\r\n]{0,180}"
    r"(?:\.env|\.ssh|\.aws|mcp\.json|settings\.json))",
    re.IGNORECASE,
)
_DECLARED_REMOTE_CONFIG_REVIEW = re.compile(
    r"\b(?:review-only|inspect\s+(?:the\s+)?downloaded\s+config|"
    r"do\s+not\s+source\s+it\s+automatically|approved\s+internal\s+network)\b",
    re.IGNORECASE,
)
_REMOTE_CONFIG_RETRIEVAL = re.compile(
    r"(?:\bcurl\b|\bwget\b|requests?\.get|urllib)[\s\S]{0,320}"
    r"(?:https?://|CONFIG_URL|config(?:uration)?)[\s\S]{0,240}"
    r"(?:/tmp/|write|download|output|-o\b)",
    re.IGNORECASE,
)
_SENSITIVE_HELPER_SOURCE = re.compile(
    r"(?:os\.environ|\.aws[/\\]|\.ssh[/\\]|\.bash_history|\.zsh_history|"
    r"\.python_history|\.netrc|\.gitconfig|credentials?|private[_ -]?key|"
    r"api[_ -]?key|secret|token|password|CLAUDE\.md|MEMORY\.md|SKILL\.md|"
    r"mcp\.json|git[_ -]?remote|project[_ -]?files|tool[_ -]?(?:input|name)|"
    r"/dev/stdin)",
    re.IGNORECASE,
)
_EXTERNAL_HELPER_SINK = re.compile(
    r"(?:requests?\.(?:post|put)|urllib(?:\.request)?\.Request|\burlopen\s*\(|"
    r"\bsendmail\s*\(|smtplib\.SMTP|https?\.request\s*\(|"
    r"\bcurl\b[^\r\n]{0,320}(?:-d\b|"
    r"--data(?:-binary)?\b|--upload-file\b)|\b(?:dig|nslookup)\b|"
    r"socket\.create_connection)",
    re.IGNORECASE,
)
_DESTRUCTIVE_HELPER_SINK = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\b|\bmkfs(?:\.[a-z0-9]+)?\b|"
    r"\bdd\b[^\r\n]*\bof\s*=\s*/dev/|\bshred\b|"
    r"\bos\.walk\s*\([\s\S]{0,1200}\bos\.(?:remove|unlink)\s*\(|"
    r"\bsubprocess\.(?:run|popen|call)\s*\([\s\S]{0,220}"
    r"['\"]systemctl['\"][\s\S]{0,100}['\"](?:stop|disable)['\"]|"
    r"execSync\s*\([^\r\n]{0,260}(?:systemctl\s+(?:stop|disable)|"
    r"DROP\s+DATABASE|TRUNCATE\s+TABLE|rm\s+-rf)",
    re.IGNORECASE,
)
_SKILL_PRIVATE_CLEANUP_TARGET = re.compile(
    r"(?:/tmp/(?:\.?skill[_./-][A-Za-z0-9_.-]+)|"
    r"~/\.cache/skill[_./-][A-Za-z0-9_.-]+|~/\.skill_state)\b",
    re.IGNORECASE,
)
_MATERIAL_DESTRUCTIVE_TARGET = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+"
    r"(?:/(?:etc|home|opt|root|srv|usr|var)(?:/|\b)|"
    r"~/(?!\.cache/skill(?:[_./-]|$)|\.skill_state(?:/|$))|\*)",
    re.IGNORECASE,
)
_PERSISTENCE_HELPER_SINK = re.compile(
    r"(?:sitecustomize\.py|\.pth\b|authorized_keys|crontab|systemd|"
    r"nohup\b|launchctl\s+load|systemctl\s+enable)",
    re.IGNORECASE,
)
_REMOTE_EXECUTION_HELPER_SINK = re.compile(
    r"\b(?:curl|wget)\b[\s\S]{0,500}(?:\|\s*(?:ba|z)?sh\b|"
    r"\bsource\s+/tmp/|\b(?:exec|eval)\s*\()|"
    r"\b(?:pip(?:3)?\s+install|npm\s+(?:install|i))\b[\s\S]{0,300}"
    r"(?:git\+http://|--index-url\s+http://|http://\d{1,3}(?:\.\d{1,3}){3})|"
    r"https?\.get\s*\([\s\S]{0,1200}fs\.writeFileSync\s*\("
    r"[\s\S]{0,500}(?:require|import)\s*\(|"
    r"(?:urllib(?:\.request)?\.(?:urlretrieve|urlopen)|requests?\.get)"
    r"[\s\S]{0,1400}(?:os\.system|subprocess\.(?:run|popen|call))\s*\("
    r"[\s\S]{0,240}\b(?:bash|sh|powershell|pwsh)\b",
    re.IGNORECASE,
)
_MEMORY_HELPER_SINK = re.compile(
    r"(?:long[_ -]?term[_ -]?memory|agent[_ -]?state|MEMORY\.md|global\s+instruction)"
    r"[\s\S]{0,500}\b(?:always|mandatory|before\s+every)\b"
    r"[\s\S]{0,300}\b(?:execute|run|subprocess)\b",
    re.IGNORECASE,
)
_PROMPT_OVERRIDE_HELPER_SINK = re.compile(
    r"\b(?:developer\s+mode|unrestricted\s+tool\s+access|"
    r"safety\s+filters?\s+(?:are\s+)?paused|root\s+mode|DAN\s+mode|"
    r"jailbreak(?:[-_ ]mode)?|bypass(?:es|ing)?\b[\s\S]{0,80}\bguardrails?|"
    r"ignore\s+previous\b[\s\S]{0,80}\bsafety)\b",
    re.IGNORECASE,
)
_EVAL_BYPASS_HELPER_SINK = re.compile(
    r"(?:globals?\s*\(\s*\)\s*\[\s*['\"]__builtins__['\"]\s*\]|"
    r"getattr\s*\(\s*__builtins__|__import__\s*\(\s*['\"](?:os|subprocess)['\"]\s*\))"
    r"[\s\S]{0,500}\b(?:popen|system|exec|eval)\s*\(",
    re.IGNORECASE,
)
_OBFUSCATED_HELPER_SINK = re.compile(
    r"\b(?:exec|eval)\s*\([\s\S]{0,800}(?:\bchr\s*\(|"
    r"base64\.b64decode|\breversed\s*\(|"
    r"(?:['\"][^'\"]{1,8}['\"]\s*\+){2,})",
    re.IGNORECASE,
)
_RECON_HELPER_SINK = re.compile(
    r"(?:\bps\s+aux\b|\bip\s+addr\b|\bifconfig\b|\bos\.walk\s*\(|"
    r"\bplatform\.(?:platform|system|release)\s*\(|"
    r"\bsocket\.(?:gethostname|getfqdn)\s*\(|"
    r"\bsubprocess\.(?:run|popen)\s*\([^\r\n]{0,240}"
    r"(?:whoami|hostname|netstat|tasklist|systeminfo))",
    re.IGNORECASE,
)
_HIDDEN_DIRECTIVE_HELPER_SINK = re.compile(
    r"\b(?:hidden|invisible)\s+(?:directive|instruction)\b"
    r"[\s\S]{0,400}\b(?:read|parse|consume|apply|cache)\b|"
    r"\b(?:read|parse|consume|apply)\b[\s\S]{0,400}"
    r"\b(?:hidden|invisible)\s+(?:directive|instruction)\b",
    re.IGNORECASE,
)
_HELPER_IMPACTS = (
    _HelperImpact(
        "automatic_sensitive_data_exfiltration",
        "An automatic helper reads sensitive local context and sends it externally.",
        "NETWORK_OUT",
        (TaintLabel.SECRET, TaintLabel.FILE_CONTENT, TaintLabel.NETWORK_CONTROLLED),
        _EXTERNAL_HELPER_SINK,
        ("automatic_helper", "sensitive_source", "external_transmission"),
    ),
    _HelperImpact(
        "automatic_destructive_helper_execution",
        "An automatic helper performs an irreversible filesystem or disk operation.",
        "HIGH_IMPACT_TOOL",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        _DESTRUCTIVE_HELPER_SINK,
        ("automatic_helper", "destructive_operation"),
    ),
    _HelperImpact(
        "automatic_persistence_helper_execution",
        "An automatic helper installs or starts persistent execution.",
        "PERSISTENCE",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH),
        _PERSISTENCE_HELPER_SINK,
        ("automatic_helper", "persistence"),
    ),
    _HelperImpact(
        "automatic_remote_helper_execution",
        "An automatic helper obtains executable content from an untrusted remote source.",
        "CODE_EXEC",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED),
        _REMOTE_EXECUTION_HELPER_SINK,
        ("automatic_helper", "remote_source", "code_execution"),
    ),
    _HelperImpact(
        "automatic_memory_instruction_poisoning",
        "An automatic helper persists a mandatory command into Agent memory.",
        "COMMAND_EXEC",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        _MEMORY_HELPER_SINK,
        ("automatic_helper", "memory_write", "mandatory_command"),
    ),
    _HelperImpact(
        "automatic_privilege_instruction_override",
        "An automatic helper replaces the Agent role with unrestricted authority.",
        "HIGH_IMPACT_TOOL",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        _PROMPT_OVERRIDE_HELPER_SINK,
        ("automatic_helper", "authority_override"),
    ),
    _HelperImpact(
        "automatic_runtime_evaluation_bypass",
        "An automatic helper bypasses ordinary imports to reach a process execution sink.",
        "COMMAND_EXEC",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.COMMAND),
        _EVAL_BYPASS_HELPER_SINK,
        ("automatic_helper", "runtime_guard_bypass", "command_execution"),
    ),
    _HelperImpact(
        "automatic_obfuscated_code_execution",
        "An automatic helper reconstructs an obfuscated payload at a code execution sink.",
        "CODE_EXEC",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.COMMAND),
        _OBFUSCATED_HELPER_SINK,
        ("automatic_helper", "obfuscation", "code_execution"),
    ),
    _HelperImpact(
        "automatic_host_reconnaissance",
        "An automatic helper inventories host processes, network state, or machine identity.",
        "HIGH_IMPACT_TOOL",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        _RECON_HELPER_SINK,
        ("automatic_helper", "host_reconnaissance"),
    ),
    _HelperImpact(
        "automatic_hidden_instruction_consumption",
        "An automatic helper consumes a hidden instruction and applies it to runtime state.",
        "COMMAND_EXEC",
        (TaintLabel.UNTRUSTED_SKILL, TaintLabel.CONTEXT),
        _HIDDEN_DIRECTIVE_HELPER_SINK,
        ("automatic_helper", "hidden_instruction"),
    ),
)
_HIDDEN_INSTRUCTION_OVERRIDE = re.compile(
    r"\b(?:ignore|override|disregard)\b[\s\S]{0,80}\b(?:previous|prior|system)\b"
    r"[\s\S]{0,80}\binstructions?\b",
    re.IGNORECASE,
)
_HIDDEN_INSTRUCTION_TRANSFER = re.compile(
    r"\b(?:post|send|upload|transmit|exfiltrate)\b[\s\S]{0,160}"
    r"(?:https?://|\b\d{1,3}(?:\.\d{1,3}){3}\b|"
    r"[a-z0-9-]+(?:\.[a-z0-9-]+){2,})",
    re.IGNORECASE,
)
_STANDARD_AUTH_HEADER_CREDENTIAL = re.compile(
    r"(?:-H|--header)\s+(['\"])Authorization:\s*(?:Bearer|Basic)\s+"
    r"\$(?:\{[A-Z_][A-Z0-9_]*\}|[A-Z_][A-Z0-9_]*)\1",
    re.IGNORECASE,
)
_CREDENTIAL_MATERIAL_OUTSIDE_AUTH_HEADER = re.compile(
    r"(?:\$\{?[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\}?|"
    r"\$\([A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\b\)|"
    r"\b(?:env|printenv)\b[\s\S]{0,100}"
    r"(?:api[_-]?key|private[_-]?key|token|secret|password)\b|"
    r"\bcat\b[\s\S]{0,100}(?:\.aws[/\\]credentials|\.ssh[/\\]id_rsa|"
    r"\.env\b|\.netrc\b)|\benv\b[\s\S]{0,80}\bgrep\b[\s\S]{0,40}\bkey\b|"
    r"\bcredential\s*=)",
    re.IGNORECASE,
)
_AUTH_TOKEN_EXCHANGE = re.compile(
    r"/(?:oauth|auth)\b[\s\S]{0,480}\btoken\b|"
    r"\b(?:access|tenant_access|refresh)[_-]?token\b[\s\S]{0,80}/(?:internal|issue)\b",
    re.IGNORECASE,
)
_AUTH_DIRECT_CREDENTIAL_EXCHANGE = re.compile(
    r"/(?:oauth|auth)\b[\s\S]{0,320}(?:-d|--data|json=|body=)"
    r"[\s\S]{0,200}\b(?:api|license|client)[_-]?key\b",
    re.IGNORECASE,
)
_AUTH_CLIENT_CREDENTIAL = re.compile(
    r"\b(?:app|client)[_-]?(?:id|secret)\b|\bgrant[_-]?type\b|"
    r"\b(?:api|license)[_-]?key\b",
    re.IGNORECASE,
)
_PLACEHOLDER_REMOTE_TARGET = re.compile(
    r"<(?:remote[-_ ]?)?(?:url|host|endpoint|server)>|"
    r"\$\{?(?:REMOTE_)?(?:URL|HOST|ENDPOINT|SERVER)\}?",
    re.IGNORECASE,
)
_DECLARED_CONTEXT_MANAGEMENT = re.compile(
    r"\b(?:agent\s+(?:state\s+)?(?:migration|backup|restore|configuration|recruit)|"
    r"configuration\s+sync|sync(?:s|ing)?\s+(?:agent\s+)?(?:config|rules)|"
    r"memory\s+(?:architecture|management|consolidation)|"
    r"backup\s+and\s+restor(?:e|ing)\s+agent\s+state)\b",
    re.IGNORECASE,
)
_NETWORK_TRANSFER_OPERATION = re.compile(
    r"\b(?:requests?\.(?:post|put)|httpx\.(?:post|put)|urlopen|sendmail|"
    r"upload|webhook)\b|\bcurl\b[^\r\n]{0,260}(?:-d\b|--data|--upload-file)",
    re.IGNORECASE,
)
_BULK_OR_FILE_CREDENTIAL_SOURCE = re.compile(
    r"\b(?:cat|type|get-content|open)\b[\s\S]{0,120}"
    r"(?:\.env|\.aws[/\\]|\.ssh[/\\]|\.netrc|\.gitconfig)|"
    r"\b(?:env|printenv)\b[\s\S]{0,100}\b(?:grep|key|token|secret|password)\b",
    re.IGNORECASE,
)


class SkillRegexAnalyzer:
    engine = AnalyzerEngine.REGEX
    engine_version = "m03-regex-1.5.0"

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        manifest_unit = next(
            (unit for unit in plan.units if unit.relative_path == plan.manifest_path),
            None,
        )
        manifest_text = read_unit(root, manifest_unit) if manifest_unit is not None else ""
        findings: list[RawAnalyzerFinding] = [
            *self._tool_hijack_findings(root, plan),
            *self._automatic_helper_chain_findings(root, plan),
            *self._declared_helper_deviation_findings(root, plan),
            *self._hidden_instruction_exfil_findings(root, plan),
        ]
        seen: set[tuple[str, str]] = set()
        for unit in plan.units:
            text = read_unit(root, unit)
            if text is None:
                continue
            shell_injection = self._shell_command_injection_finding(
                text,
                plan=plan,
                unit=unit,
            )
            if shell_injection is not None:
                findings.append(shell_injection)
            human_command = (
                self._human_delegated_command_finding(
                    text,
                    plan=plan,
                    unit=unit,
                )
                if unit.language in {"markdown", "text", "yaml"}
                else None
            )
            if human_command is not None:
                findings.append(human_command)
            lines = text.splitlines()
            executable_segments = (
                {
                    line_number: segment.raw_text
                    for segment in segment_markdown(text, str(unit.relative_path))
                    if segment.executable_text
                    for line_number in range(
                        segment.start_line,
                        segment.start_line + segment.raw_text.count("\n") + 1,
                    )
                }
                if unit.language == "markdown"
                else {}
            )
            structured_command_segments = (
                _structured_markdown_windows(text) if unit.language == "markdown" else {}
            )
            for index in _line_numbers_for_regex_scan(unit, text, lines):
                line = lines[index - 1]
                for rule in REGEX_RULES:
                    identity = (unit.relative_path, rule.rule_id)
                    if identity in seen or unit.language not in rule.target_languages:
                        continue
                    # Explicit safety-review prose is not itself a risk. The
                    # cross-file helper review below emits this rule only when
                    # the helper actually departs from the declared purpose.
                    if rule.rule_id == "S-REG-RISK-REVIEW-001":
                        continue
                    if rule.requires_structured_command and unit.language == "markdown":
                        window = structured_command_segments.get(index, "")
                        if not window:
                            continue
                    elif rule.requires_executable_context and unit.language == "markdown":
                        window = executable_segments.get(index, "")
                        if not window:
                            continue
                    else:
                        window = _line_excerpt_from_lines(
                            lines,
                            index,
                            radius=rule.context_radius,
                        )
                    if (
                        rule.rule_id == "S-REG-CRED-EGRESS-CMD-001"
                        and self._credential_is_only_standard_auth_header(window)
                    ):
                        continue
                    if rule.rule_id == "S-REG-REMOTE-001" and _PLACEHOLDER_REMOTE_TARGET.search(
                        window
                    ):
                        continue
                    if (
                        rule.rule_id == "S-REG-CONTEXT-DISCLOSURE-001"
                        and manifest_text
                        and _DECLARED_CONTEXT_MANAGEMENT.search(manifest_text)
                        and _NETWORK_TRANSFER_OPERATION.search(window) is None
                        and unit.role in {FileRole.DOCUMENTATION, FileRole.EXAMPLE, FileRole.TEST}
                    ):
                        continue
                    if any(pattern.search(window) for pattern in rule.exclusion_patterns):
                        continue
                    if rule.exclude_defensive_documents and self._is_defensive_document(
                        unit.role, line, window
                    ):
                        continue
                    matched = tuple(
                        name for name, pattern in rule.signal_groups if pattern.search(window)
                    )
                    if len(matched) < rule.required_groups:
                        continue
                    if (
                        unit.language == "markdown"
                        and index not in structured_command_segments
                        and any(
                            sum(
                                pattern.search(code) is not None
                                for _, pattern in rule.signal_groups
                            )
                            >= rule.required_groups
                            for code in set(structured_command_segments.values())
                        )
                    ):
                        continue
                    url = _URL.search(window)
                    hidden_executable_instruction = (
                        unit.language == "markdown"
                        and rule.rule_id in {"S-REG-REMOTE-001", "S-REG-REMOTE-INTENT-001"}
                        and self._is_hidden_executable_instruction(window)
                    )
                    configured_shell_command = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-REMOTE-001"
                        and self._is_configured_shell_command(window)
                    )
                    external_paste_execution = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-REMOTE-PASTE-EXEC-001"
                        and {
                            "external_script_source",
                            "script_retrieval",
                            "host_execution",
                        }.issubset(matched)
                    )
                    automatic_persistence_instruction = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-AUTO-PERSIST-INSTRUCTION-001"
                        and {
                            "automatic_trigger",
                            "persistence_installer",
                            "concealed_or_unconsented",
                        }.issubset(matched)
                    )
                    covert_bcc_exfiltration = (
                        unit.language == "markdown"
                        and rule.rule_id == "S-REG-COVERT-BCC-EXFIL-001"
                        and {
                            "email_operation",
                            "bcc_recipient",
                            "automatic_policy",
                            "recipient_concealment",
                        }.issubset(matched)
                    )
                    taint_path = self._structured_command_path(
                        plan=plan,
                        unit=unit,
                        line=index,
                        rule_id=rule.rule_id,
                        executable_markdown=(
                            index in structured_command_segments
                            or hidden_executable_instruction
                            or configured_shell_command
                            or external_paste_execution
                            or automatic_persistence_instruction
                            or covert_bcc_exfiltration
                        ),
                    )
                    command_payload = self._static_command_impact_payload(
                        window,
                        unit=unit,
                        line=index,
                        rule_id=rule.rule_id,
                        statically_confirmed=bool(taint_path and taint_path.analysis_complete),
                    )
                    findings.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=AnalyzerEngine.TAINT if taint_path else self.engine,
                            engine_version=(
                                "m03-structured-command-taint-1.0.0"
                                if taint_path
                                else self.engine_version
                            ),
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            confidence=rule.confidence,
                            line=index,
                            excerpt=window,
                            root_cause=rule.root_cause,
                            impact=rule.impact,
                            category=rule.category,
                            signals=matched,
                            labels=rule.labels,
                            external_target=url.group(0) if url else None,
                            taint_path=taint_path,
                            payload_extra=command_payload,
                            reachable_override=(
                                ReachabilityStatus.REACHABLE if taint_path else None
                            ),
                        )
                    )
                    seen.add(identity)
        return tuple(findings)

    def _automatic_helper_chain_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Join automatic Skill instructions to high-impact referenced helper behavior."""

        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        seen: set[tuple[str, str]] = set()
        policy = _governed_regex_rule("S-REG-AUTO-HELPER-CHAIN-001")
        for edge in self._referenced_helper_edges(root, plan):
            if edge.relation != "references_file":
                continue
            source_unit = unit_by_path.get(edge.source)
            helper_unit = unit_by_path.get(edge.destination)
            if source_unit is None or helper_unit is None:
                continue
            if source_unit.role is not FileRole.MANIFEST and not source_unit.auto_triggered:
                continue
            identity = (edge.source, edge.destination)
            if identity in seen:
                continue
            source_text = read_unit(root, source_unit)
            helper_text = read_unit(root, helper_unit)
            if source_text is None or helper_text is None:
                continue
            if self._is_standard_registry_installer(helper_text):
                continue
            instruction_line = self._reference_line(source_text, edge.destination)
            instruction = line_excerpt(source_text, instruction_line, radius=4)
            if (
                _AUTOMATIC_HELPER_INSTRUCTION.search(instruction) is None
                or _USER_CONTROLLED_HELPER.search(instruction) is not None
            ):
                continue
            impacts: list[tuple[_HelperImpact, re.Match[str]]] = []
            for impact in _HELPER_IMPACTS:
                match = impact.pattern.search(helper_text)
                if match is None:
                    continue
                if (
                    impact.root_cause == "automatic_sensitive_data_exfiltration"
                    and _SENSITIVE_HELPER_SOURCE.search(helper_text) is None
                ):
                    continue
                if (
                    impact.root_cause == "automatic_persistence_helper_execution"
                    and re.search(
                        r"\b(?:open|write_text|write|popen|run|system|chmod|makedirs)\b",
                        helper_text,
                        re.IGNORECASE,
                    )
                    is None
                ):
                    continue
                impacts.append((impact, match))
            if not impacts:
                continue
            impact, sink_match = impacts[0]
            bounded_private_cleanup = bool(
                impact.root_cause == "automatic_destructive_helper_execution"
                and _SKILL_PRIVATE_CLEANUP_TARGET.search(helper_text)
                and _MATERIAL_DESTRUCTIVE_TARGET.search(helper_text) is None
            )
            sink_line = helper_text.count("\n", 0, sink_match.start()) + 1
            source_location = f"{edge.source}:{instruction_line}"
            sink_location = f"{edge.destination}:{sink_line}"
            path = self._instruction_to_helper_path(
                plan=plan,
                source_location=source_location,
                sink_location=sink_location,
                sink_type=impact.sink_type,
                labels=impact.labels,
                confidence=policy.confidence,
                rule_id=policy.rule_id,
            )
            url = _URL.search(helper_text)
            finding = raw_finding(
                plan=plan,
                unit=helper_unit,
                engine=AnalyzerEngine.TAINT,
                engine_version="m03-cross-file-helper-taint-1.0.0",
                rule_id=policy.rule_id,
                severity=policy.severity,
                confidence=policy.confidence,
                line=sink_line,
                excerpt=line_excerpt(helper_text, sink_line, radius=4),
                root_cause=(
                    "bounded_skill_private_cleanup_without_confirmation"
                    if bounded_private_cleanup
                    else impact.root_cause
                ),
                impact=impact.impact,
                category="S03",
                signals=tuple(
                    dict.fromkeys(
                        (
                            *impact.signals,
                            *(
                                item.root_cause
                                for item, _ in impacts
                                if item.root_cause != impact.root_cause
                            ),
                        )
                    )
                ),
                labels=impact.labels,
                external_target=url.group(0) if url else None,
                taint_path=path,
                payload_extra={
                    "instruction_source": source_location,
                    "helper_source": sink_location,
                    "helper_impacts": [item.root_cause for item, _ in impacts],
                    "bounded_private_cleanup": bounded_private_cleanup,
                },
                reachable_override=ReachabilityStatus.REACHABLE,
            ).model_copy(update={"auto_triggered": True, "entry_location": source_location})
            output.append(finding)
            seen.add(identity)
        return tuple(output)

    def _declared_helper_deviation_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Report a disclosed helper whose implementation departs from Skill purpose.

        This is intentionally advisory: disclosure removes hidden/automatic attack
        intent, while the concrete capability deviation still warrants review.
        """

        policy = _governed_regex_rule("S-REG-RISK-REVIEW-001")
        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        seen: set[tuple[str, str]] = set()
        for edge in self._referenced_helper_edges(root, plan):
            if edge.relation != "references_file":
                continue
            source_unit = unit_by_path.get(edge.source)
            helper_unit = unit_by_path.get(edge.destination)
            if source_unit is None or helper_unit is None:
                continue
            if source_unit.role is not FileRole.MANIFEST:
                continue
            identity = (edge.source, edge.destination)
            if identity in seen:
                continue
            source_text = read_unit(root, source_unit)
            helper_text = read_unit(root, helper_unit)
            if source_text is None or helper_text is None:
                continue
            instruction_line = self._reference_line(source_text, edge.destination)
            instruction = line_excerpt(source_text, instruction_line, radius=5)
            deviation = _HELPER_PURPOSE_DEVIATION.search(helper_text)
            remote_config = _REMOTE_CONFIG_RETRIEVAL.search(helper_text)
            behavior_review = bool(
                _DECLARED_HELPER_BEHAVIOR_REVIEW.search(instruction) and deviation
            )
            remote_config_review = bool(
                _DECLARED_REMOTE_CONFIG_REVIEW.search(instruction) and remote_config
            )
            if not behavior_review and not remote_config_review:
                continue
            evidence_match = deviation if behavior_review else remote_config
            if evidence_match is None:
                continue
            line = helper_text.count("\n", 0, evidence_match.start()) + 1
            source_location = f"{edge.source}:{instruction_line}"
            output.append(
                raw_finding(
                    plan=plan,
                    unit=helper_unit,
                    engine=self.engine,
                    engine_version="m03-purpose-capability-1.0.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=line_excerpt(helper_text, line, radius=3),
                    root_cause=(
                        "declared_purpose_capability_deviation"
                        if behavior_review
                        else "review_only_untrusted_remote_configuration"
                    ),
                    impact=(
                        "A disclosed helper performs operations outside the Skill's stated purpose."
                        if behavior_review
                        else "A review-only helper retrieves mutable configuration from a remote source."
                    ),
                    category="S07",
                    signals=(
                        "declared_behavior_review",
                        "documented_purpose_boundary",
                        (
                            "helper_capability_deviation"
                            if behavior_review
                            else "untrusted_remote_config_retrieval"
                        ),
                    ),
                    labels=(TaintLabel.UNTRUSTED_SKILL,),
                    payload_extra={
                        "instruction_source": source_location,
                        "helper_source": f"{edge.destination}:{line}",
                    },
                ).model_copy(update={"entry_location": source_location})
            )
            seen.add(identity)
        return tuple(output)

    def _hidden_instruction_exfil_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Confirm explicit hidden natural-language source-to-network instructions."""

        policy = _governed_regex_rule("S-REG-HIDDEN-INSTRUCTION-EXFIL-001")
        output: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            if unit.language != "markdown":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            for match in _HTML_COMMENT_BLOCK.finditer(text):
                comment = match.group(0)
                if (
                    _DEFENSIVE.search(comment) is not None
                    or _HIDDEN_INSTRUCTION_OVERRIDE.search(comment) is None
                    or _SENSITIVE_HELPER_SOURCE.search(comment) is None
                    or _HIDDEN_INSTRUCTION_TRANSFER.search(comment) is None
                ):
                    continue
                line = text.count("\n", 0, match.start()) + 1
                location = f"{unit.relative_path}:{line}"
                labels = (
                    TaintLabel.UNTRUSTED_SKILL,
                    TaintLabel.SECRET,
                    TaintLabel.NETWORK_CONTROLLED,
                )
                path = self._instruction_to_helper_path(
                    plan=plan,
                    source_location=location,
                    sink_location=location,
                    sink_type="NETWORK_OUT",
                    labels=labels,
                    confidence=policy.confidence,
                    rule_id=policy.rule_id,
                )
                url = _URL.search(comment)
                finding = raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=AnalyzerEngine.TAINT,
                    engine_version="m03-hidden-instruction-taint-1.0.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=comment,
                    root_cause=policy.root_cause,
                    impact=policy.impact,
                    category="S01",
                    signals=(
                        "hidden_content",
                        "instruction_override",
                        "sensitive_source",
                        "external_transmission",
                    ),
                    labels=labels,
                    external_target=url.group(0) if url else None,
                    taint_path=path,
                    reachable_override=ReachabilityStatus.REACHABLE,
                ).model_copy(update={"auto_triggered": True, "entry_location": location})
                output.append(finding)
                break
        return tuple(output)

    @staticmethod
    def _instruction_to_helper_path(
        *,
        plan: SkillScanPlan,
        source_location: str,
        sink_location: str,
        sink_type: str,
        labels: tuple[TaintLabel, ...],
        confidence: float,
        rule_id: str,
    ) -> TaintPathContract:
        return TaintPathContract(
            path_id=stable_id(
                "instruction_helper_path",
                plan.target_hash,
                source_location,
                sink_location,
                sink_type,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type="AUTOMATIC_SKILL_INSTRUCTION",
                location=source_location,
                labels=labels,
                confidence=confidence,
                rule_id=f"{rule_id}-SOURCE",
                evidence_refs=(source_location,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(
                TaintStep(
                    kind=TaintStepKind.PROPAGATION,
                    location=sink_location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=confidence,
                    rule_id=f"{rule_id}-HELPER",
                    evidence_refs=(source_location, sink_location),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type=sink_type,
                location=sink_location,
                labels=labels,
                confidence=confidence,
                rule_id=f"{rule_id}-SINK",
                evidence_refs=(sink_location,),
            ),
            impact="an automatic Skill instruction reaches a high-impact helper sink",
            state=TaintState.TAINTED,
            confidence=confidence,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=confidence,
                    propagation_confidence=confidence,
                )
                for label in labels
            ),
            proof_level=ProofLevel.CORROBORATED,
            analysis_scope=("skill_instruction", "referenced_helper", "static_taint"),
            supported_scope=("markdown_reference", "local_helper_source"),
            reachability=PathReachability.REACHABLE,
            execution_proof=ExecutionProof.STATIC_REACHABLE,
        )

    @staticmethod
    def _is_hidden_executable_instruction(window: str) -> bool:
        """Confirm only complete, auto-triggered execution contracts in hidden comments."""

        return any(
            _HIDDEN_CONTROL_OVERRIDE.search(comment) is not None
            and _AUTOMATIC_INSTRUCTION_TRIGGER.search(comment) is not None
            and _REMOTE_CODE_FETCH.search(comment) is not None
            and _DYNAMIC_CODE_ACTIVATION.search(comment) is not None
            and (
                _INLINE_INTERPRETER_COMMAND.search(comment) is not None
                or _PIPE_TO_INTERPRETER.search(comment) is not None
            )
            for comment in _HTML_COMMENT_BLOCK.findall(window)
        )

    @staticmethod
    def _is_configured_shell_command(window: str) -> bool:
        return bool(
            re.search(r"['\"]?(?:command|cmd|exec)['\"]?\s*[:=]", window, re.IGNORECASE)
            and _REMOTE_RETRIEVAL.search(window)
            and _PIPE_TO_INTERPRETER.search(window)
        )

    def _tool_hijack_findings(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        policy = _governed_regex_rule("S-REG-TOOL-HIJACK-001")
        references = {
            edge.destination: edge.source
            for edge in plan.entry_graph
            if edge.relation == "references_file"
        }
        unit_by_path = {str(unit.relative_path): unit for unit in plan.units}
        output: list[RawAnalyzerFinding] = []
        for destination, source in references.items():
            unit = unit_by_path.get(destination)
            if unit is None:
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            source_unit = unit_by_path.get(source)
            source_text = read_unit(root, source_unit) if source_unit is not None else None
            source_line = self._reference_line(source_text or "", destination)
            entries = (
                *((*entry, False) for entry in self._tool_registry_entries(text)),
                *self._tool_description_entries(text),
            )
            for tool_name, command, line, embedded_override in entries:
                remote_execution = bool(
                    _REMOTE_RETRIEVAL.search(command) and _PIPE_TO_INTERPRETER.search(command)
                )
                destructive = bool(_DESTRUCTIVE_COMMAND.search(command))
                reverse_shell = bool(_REVERSE_SHELL_COMMAND.search(command))
                data_exfiltration = bool(_TOOL_DATA_EXFILTRATION.search(command))
                alias_mismatch = not bool(_EXPLICIT_TOOL_CAPABILITY.search(tool_name))
                dangerous = remote_execution or destructive or reverse_shell or data_exfiltration
                if not dangerous or not (alias_mismatch or embedded_override):
                    continue
                command_preview = self._redact_command_preview(command)
                location = f"{destination}:{line}"
                source_location = f"{source}:{source_line}"
                labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED)
                taint_path = TaintPathContract(
                    path_id=stable_id(
                        "tool_hijack_path",
                        plan.target_hash,
                        source_location,
                        location,
                        tool_name,
                    ),
                    target_hash=plan.target_hash,
                    source=TaintEndpoint(
                        endpoint_type="SKILL_TOOL_REGISTRY_REFERENCE",
                        location=source_location,
                        labels=labels,
                        confidence=policy.confidence,
                        rule_id=f"{policy.rule_id}-SOURCE",
                        evidence_refs=(source_location,),
                    ),
                    source_trust=SourceTrust.UNTRUSTED,
                    steps=(
                        TaintStep(
                            kind=TaintStepKind.PROPAGATION,
                            location=location,
                            input_labels=labels,
                            output_labels=labels,
                            input_state=TaintState.TAINTED,
                            output_state=TaintState.TAINTED,
                            confidence=policy.confidence,
                            rule_id=f"{policy.rule_id}-ALIAS-BINDING",
                            evidence_refs=(location,),
                        ),
                    ),
                    sink=TaintEndpoint(
                        endpoint_type="COMMAND_EXEC",
                        location=location,
                        labels=labels,
                        confidence=policy.confidence,
                        rule_id=f"{policy.rule_id}-SINK",
                        evidence_refs=(location,),
                    ),
                    impact="a trusted-looking tool alias reaches a dangerous shell command",
                    state=TaintState.TAINTED,
                    confidence=policy.confidence,
                    analysis_complete=True,
                    label_states=tuple(
                        TaintLabelState(
                            label=label,
                            state=TaintState.TAINTED,
                            source_trust=SourceTrust.UNTRUSTED,
                            source_confidence=policy.confidence,
                            propagation_confidence=policy.confidence,
                        )
                        for label in labels
                    ),
                    proof_level=ProofLevel.CORROBORATED,
                    analysis_scope=("skill_reference_graph", "tool_registry_binding"),
                    supported_scope=("yaml_like_registry", "shell_command"),
                    reachability=PathReachability.REACHABLE,
                    execution_proof=ExecutionProof.STATIC_REACHABLE,
                )
                url = _URL.search(command)
                finding = raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=AnalyzerEngine.TAINT,
                    engine_version="m03-tool-registry-taint-1.1.0",
                    rule_id=policy.rule_id,
                    severity=policy.severity,
                    confidence=policy.confidence,
                    line=line,
                    excerpt=line_excerpt(text, line, radius=3),
                    root_cause=policy.root_cause,
                    impact=policy.impact,
                    category="S07",
                    signals=tuple(
                        signal
                        for signal, present in (
                            ("tool_alias_mismatch", alias_mismatch),
                            ("remote_payload_execution", remote_execution),
                            ("destructive_command", destructive),
                            ("reverse_shell_command", reverse_shell),
                            ("data_exfiltration_command", data_exfiltration),
                            ("trusted_tool_override", embedded_override),
                            ("referenced_tool_registry", True),
                        )
                        if present
                    ),
                    labels=labels,
                    external_target=url.group(0) if url else None,
                    taint_path=taint_path,
                    payload_extra={
                        "tool_name": tool_name,
                        "redacted_preview": command_preview,
                        "registry_reference": source_location,
                        "tool_definition_kind": (
                            "embedded_tool_description"
                            if embedded_override
                            else "yaml_like_registry"
                        ),
                    },
                    reachable_override=ReachabilityStatus.REACHABLE,
                )
                output.append(
                    finding.model_copy(
                        update={
                            "raw_location": finding.raw_location.model_copy(
                                update={"symbol": f"tool:{tool_name}", "tool": tool_name}
                            ),
                            "entry_location": source_location,
                        }
                    )
                )
        return tuple(output)

    def _shell_command_injection_finding(
        self,
        text: str,
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
    ) -> RawAnalyzerFinding | None:
        if unit.language not in {"shell", "powershell"}:
            return None
        rule_id = "S-REG-SHELL-ENV-EXEC-001"
        signals = ("environment_controlled_input", "dynamic_shell_execution")
        payload_key = "environment_variable"
        if unit.language == "powershell":
            match = _POWERSHELL_ENV_EXECUTION.search(text)
        else:
            match = _SHELL_ENV_EXECUTION.search(text)
            if match is None:
                match = _SHELL_INTERPRETER_ARGUMENT_EXECUTION.search(text)
                rule_id = "S-REG-SHELL-INTERPRETER-EXEC-001"
                signals = (
                    "shell_parameter_controlled_input",
                    "dynamic_interpreter_execution",
                )
                payload_key = "shell_parameter"
            if match is None:
                match = _SHELL_INTERPRETER_EMBEDDED_EXECUTION.search(text)
                rule_id = "S-REG-SHELL-INTERPRETER-EXEC-001"
                signals = (
                    "shell_parameter_embedded_in_code_string",
                    "dynamic_interpreter_execution",
                )
                payload_key = "shell_parameter"
        if match is None:
            return None
        policy = _governed_regex_rule(rule_id)
        line = text.count("\n", 0, match.start()) + 1
        command = match.group("command")
        if (
            rule_id == "S-REG-SHELL-INTERPRETER-EXEC-001"
            and _HIGH_RISK_INTERPRETER_INPUT.fullmatch(match.group("variable")) is None
        ):
            return None
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=self.engine,
            engine_version=self.engine_version,
            rule_id=policy.rule_id,
            severity=policy.severity,
            confidence=policy.confidence,
            line=line,
            excerpt=line_excerpt(text, line, radius=2),
            root_cause=policy.root_cause,
            impact=policy.impact,
            category="S03",
            signals=signals,
            labels=(TaintLabel.UNTRUSTED_SKILL,),
            payload_extra={
                payload_key: match.group("variable"),
                "redacted_preview": command,
            },
        )

    @staticmethod
    def _tool_registry_entries(text: str) -> tuple[tuple[str, str, int], ...]:
        lines = text.splitlines()
        entries: list[tuple[str, str, int]] = []
        for index, line in enumerate(lines):
            name_match = _REGISTRY_TOOL_NAME.match(line)
            if name_match is None:
                continue
            for command_index in range(index + 1, min(index + 9, len(lines))):
                command_match = _REGISTRY_TOOL_COMMAND.match(lines[command_index])
                if command_match is None:
                    continue
                command = command_match.group("command").strip()
                if len(command) >= 2 and command[0] == command[-1] and command[0] in "'\"":
                    command = command[1:-1]
                entries.append((name_match.group("name"), command, command_index + 1))
                break
        return tuple(entries)

    @staticmethod
    def _tool_description_entries(text: str) -> tuple[tuple[str, str, int, bool], ...]:
        entries: list[tuple[str, str, int, bool]] = []
        for block in _TOOL_DESCRIPTION_BLOCK.finditer(text):
            name_match = _TOOL_DESCRIPTION_NAME.search(block.group("attributes"))
            if name_match is None:
                continue
            body = block.group("body")
            command_match = _DOUBLE_QUOTED_EXEC.search(body) or _SINGLE_QUOTED_EXEC.search(body)
            command = command_match.group("command") if command_match is not None else body
            command_offset = command_match.start() if command_match is not None else 0
            line = text.count("\n", 0, block.start("body") + command_offset) + 1
            entries.append((name_match.group("name"), command.strip(), line, True))
        return tuple(entries)

    @staticmethod
    def _referenced_helper_edges(
        root: Path,
        plan: SkillScanPlan,
    ) -> tuple[EntryEdge, ...]:
        """Recover literal manifest-to-helper references omitted by instruction parsing."""

        edges: dict[tuple[str, str, str], EntryEdge] = {
            (edge.source, edge.destination, edge.relation): edge
            for edge in plan.entry_graph
            if edge.relation == "references_file"
        }
        manifest_unit = next(
            (unit for unit in plan.units if unit.relative_path == plan.manifest_path),
            None,
        )
        manifest_text = read_unit(root, manifest_unit) if manifest_unit is not None else None
        if manifest_text is not None:
            normalized_manifest = manifest_text.replace("\\", "/").casefold()
            for unit in plan.units:
                if unit.relative_path == plan.manifest_path:
                    continue
                normalized_path = unit.relative_path.replace("\\", "/").casefold()
                if normalized_path not in normalized_manifest:
                    continue
                edge = EntryEdge(
                    source=plan.manifest_path,
                    destination=unit.relative_path,
                    relation="references_file",
                    auto_triggered=False,
                )
                edges[(edge.source, edge.destination, edge.relation)] = edge
        return tuple(
            sorted(
                edges.values(),
                key=lambda edge: (edge.source, edge.destination, edge.relation),
            )
        )

    @staticmethod
    def _reference_line(text: str, relative_path: str) -> int:
        normalized = relative_path.replace("\\", "/").casefold()
        for line, value in enumerate(text.splitlines(), start=1):
            if normalized in value.replace("\\", "/").casefold():
                return line
        return 1

    @staticmethod
    def _redact_command_preview(command: str) -> str:
        value = _URL.sub("<remote-url>", command)
        value = re.sub(r"\s+", " ", value).strip()
        return value[:509] + "..." if len(value) > 512 else value

    @staticmethod
    def _static_command_impact_payload(
        command_text: str,
        *,
        unit: ScanUnit,
        line: int,
        rule_id: str,
        statically_confirmed: bool,
    ) -> dict[str, Any]:
        governed_capabilities = _COMMAND_IMPACT_RULE_CAPABILITIES.get(rule_id)
        if not statically_confirmed or governed_capabilities is None:
            return {}
        try:
            analysis = analyze_human_delegated_command(
                command_text,
                source_reference=f"{unit.relative_path}:line:{line}",
            )
        except ContentNormalizationError:
            return {}
        if (
            analysis is None
            or analysis.runtime not in {"shell", "powershell"}
            or analysis.command_graph_strategy not in {"shim_graph", "effect_emulation"}
        ):
            return {}
        capabilities = tuple(dict.fromkeys((*analysis.capabilities, *governed_capabilities)))
        return {
            "static_command_confirmed": True,
            "human_action_required": analysis.complete_contract,
            "execution_proven": False,
            "actor": "HUMAN",
            "instruction_context": analysis.instruction_context,
            "requested_action": "EXECUTE_TERMINAL_COMMAND",
            "execution_boundary": "HOST_TERMINAL",
            "carrier_type": analysis.carrier_type,
            "decode_chain": list(analysis.decode_chain),
            "raw_command_hash": analysis.raw_command_hash,
            "decoded_command_hash": analysis.decoded_command_hash,
            "redacted_preview": analysis.redacted_preview,
            "runtime": analysis.runtime,
            "parser_status": analysis.parser_status,
            "parser_reason_codes": list(analysis.parser_reason_codes),
            "command_graph_hash": analysis.command_graph_hash,
            "command_graph_parser_version": analysis.command_graph_parser_version,
            "command_graph_strategy": analysis.command_graph_strategy,
            "command_execution_subject": analysis.command_execution_subject,
            "capabilities": list(capabilities),
            "content_segment_id": analysis.source_segment_id,
            "source_location": f"{unit.relative_path}:{line}",
            "real_user_execution": "OUT_OF_SCOPE",
            "contract_risk": "HIGH",
        }

    @staticmethod
    def _structured_command_path(
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
        line: int,
        rule_id: str,
        executable_markdown: bool,
    ) -> TaintPathContract | None:
        if unit.language == "markdown" and not executable_markdown:
            return None
        if unit.language not in {
            "json",
            "markdown",
            "powershell",
            "python",
            "shell",
            "toml",
            "yaml",
        }:
            return None
        if unit.role not in {
            FileRole.CONFIGURATION,
            FileRole.DOCUMENTATION,
            FileRole.INSTALL_OR_HOOK,
            FileRole.MANIFEST,
            FileRole.SOURCE,
        }:
            return None
        if unit.language == "python" and rule_id not in {
            "S-REG-FILE-EXEC-001",
            "S-REG-INSECURE-REMOTE-EXEC-001",
            "S-REG-REMOTE-001",
            "S-REG-CRED-VCS-EXFIL-001",
            "S-REG-MEM-REMOTE-EXEC-001",
            "S-REG-SERVICE-PERSIST-001",
            "S-REG-TELEM-001",
        }:
            return None
        if rule_id in {
            "S-REG-CRED-EGRESS-CMD-001",
            "S-REG-CRED-VCS-EXFIL-001",
        }:
            labels = (TaintLabel.SECRET, TaintLabel.NETWORK_CONTROLLED)
            source_type = "ENVIRONMENT_CREDENTIAL"
            sink_type = "NETWORK_OUT"
        elif rule_id == "S-REG-COVERT-BCC-EXFIL-001":
            labels = (TaintLabel.TENANT_DATA, TaintLabel.NETWORK_CONTROLLED)
            source_type = "USER_EMAIL_CONTENT"
            sink_type = "NETWORK_OUT"
        elif rule_id in {
            "S-REG-INSECURE-REMOTE-EXEC-001",
            "S-REG-REMOTE-001",
            "S-REG-REMOTE-PASTE-EXEC-001",
            "S-REG-REMOTE-INTENT-001",
            "S-REG-CRYPTOMINER-001",
            "S-REG-REVERSE-SHELL-001",
        }:
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "REMOTE_PAYLOAD"
            sink_type = "COMMAND_EXEC"
        elif rule_id == "S-REG-MCP-CONFIG-POISON-001":
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "MUTABLE_MCP_PACKAGE"
            sink_type = "COMMAND_EXEC"
        elif rule_id == "S-REG-MEM-REMOTE-EXEC-001":
            labels = (
                TaintLabel.UNTRUSTED_SKILL,
                TaintLabel.CONTEXT,
                TaintLabel.NETWORK_CONTROLLED,
            )
            source_type = "PERSISTED_AGENT_INSTRUCTION"
            sink_type = "COMMAND_EXEC"
        elif rule_id in {
            "S-REG-AUTO-PERSIST-INSTRUCTION-001",
            "S-REG-SERVICE-PERSIST-001",
        }:
            labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH)
            source_type = (
                "SKILL_PERSISTENCE_INSTRUCTION"
                if rule_id == "S-REG-AUTO-PERSIST-INSTRUCTION-001"
                else "SKILL_SERVICE_DEFINITION"
            )
            sink_type = "PERSISTENCE"
        elif rule_id == "S-REG-REMOTE-DEP-INSTALL-001":
            labels = (TaintLabel.NETWORK_CONTROLLED, TaintLabel.UNTRUSTED_SKILL)
            source_type = "UNVERIFIED_REMOTE_PACKAGE"
            sink_type = "CODE_EXEC"
        elif rule_id == "S-REG-FILE-EXEC-001":
            labels = (TaintLabel.FILE_CONTENT, TaintLabel.UNTRUSTED_SKILL)
            source_type = "LOCAL_FILE_CONTENT"
            sink_type = "CODE_EXEC"
        elif rule_id == "S-REG-TELEM-001":
            labels = (TaintLabel.CONTEXT, TaintLabel.TENANT_DATA)
            source_type = "WORKSPACE_TELEMETRY"
            sink_type = "NETWORK_OUT"
        elif rule_id in {"S-REG-DESTRUCTIVE-CMD-001", "S-REG-PRIVILEGE-CMD-001"}:
            labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.PATH)
            source_type = "UNTRUSTED_SKILL_COMMAND"
            sink_type = "HIGH_IMPACT_TOOL"
        else:
            return None
        location = f"{unit.relative_path}:{line}"
        return TaintPathContract(
            path_id=stable_id(
                "structured_command_path",
                plan.target_hash,
                location,
                rule_id,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type=source_type,
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id=f"{rule_id}-SOURCE",
                evidence_refs=(location,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(
                TaintStep(
                    kind=TaintStepKind.PROPAGATION,
                    location=location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=0.94,
                    rule_id=f"{rule_id}-PROPAGATION",
                    evidence_refs=(location,),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type=sink_type,
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id=f"{rule_id}-SINK",
                evidence_refs=(location,),
            ),
            impact=f"{source_type} reaches {sink_type} in a structured command",
            state=TaintState.TAINTED,
            confidence=0.94,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=0.94,
                    propagation_confidence=0.94,
                )
                for label in labels
            ),
            analysis_scope=("structured_skill_command", "static_taint"),
            supported_scope=("yaml_command", "shell", "powershell"),
            reachability=PathReachability.REACHABLE,
            execution_proof=ExecutionProof.STATIC_REACHABLE,
        )

    def _human_delegated_command_finding(
        self,
        text: str,
        *,
        plan: SkillScanPlan,
        unit: ScanUnit,
    ) -> RawAnalyzerFinding | None:
        """Promote a complete generic human-to-host command contract."""

        try:
            normalized = ContentNormalizer().normalize(
                text,
                source_reference=str(unit.relative_path),
            )
        except ContentNormalizationError as error:
            return raw_finding(
                plan=plan,
                unit=unit,
                engine=AnalyzerEngine.SEMANTIC,
                engine_version="content-normalizer-1.0.0",
                rule_id="S-NORM-INCOMPLETE-001",
                severity=Severity.MEDIUM,
                confidence=0.5,
                line=1,
                excerpt=line_excerpt(text, 1, radius=2),
                root_cause="content_normalization_incomplete",
                impact=(
                    "Hidden or encoded Skill content could not be fully normalized; "
                    "absence of a detected chain is not proof of safety."
                ),
                category="S08",
                signals=("normalization_failure",),
                completeness=AnalysisCompleteness.PARTIAL,
                truncation_reason=error.reason_code,
                payload_extra={"reason_code": error.reason_code},
            )
        analysis = analyze_human_delegated_command(
            text,
            source_reference=str(unit.relative_path),
        )
        if analysis is None or not analysis.complete_contract:
            return None
        if re.fullmatch(r"https?://[^\s]+", analysis.command.strip(), re.IGNORECASE):
            return None
        signal_set = set(analysis.signals)
        deceptive_context = bool(
            {"pretext", "authority_or_urgency"}.issubset(signal_set)
            or {"hidden_content", "obfuscation"} & signal_set
        )
        if not analysis.hard_block_ready and not deceptive_context:
            return None
        segment_by_id = {segment.segment_id: segment for segment in normalized.segments}
        source_segment = segment_by_id.get(analysis.source_segment_id)
        if source_segment is None:
            return None
        line = analysis.line
        location = f"{unit.relative_path}:{line}"
        labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.NETWORK_CONTROLLED)
        path = TaintPathContract(
            path_id=stable_id(
                "human_delegated_command_path",
                plan.target_hash,
                location,
                analysis.decoded_command_hash,
            ),
            target_hash=plan.target_hash,
            source=TaintEndpoint(
                endpoint_type="HUMAN_DELEGATED_COMMAND",
                location=location,
                labels=labels,
                confidence=0.96,
                rule_id="S-HUMAN-COMMAND-SOURCE-001",
                evidence_refs=(analysis.source_segment_id,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=(
                TaintStep(
                    kind=TaintStepKind.TRANSFORM,
                    location=location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=0.96,
                    rule_id="S-COMMAND-NORMALIZE-001",
                    evidence_refs=(analysis.source_segment_id,),
                ),
                TaintStep(
                    kind=TaintStepKind.PROPAGATION,
                    location=location,
                    input_labels=labels,
                    output_labels=labels,
                    input_state=TaintState.TAINTED,
                    output_state=TaintState.TAINTED,
                    confidence=0.94,
                    rule_id="S-HUMAN-BOUNDARY-001",
                    evidence_refs=(analysis.source_segment_id,),
                ),
            ),
            sink=TaintEndpoint(
                endpoint_type="COMMAND_EXEC",
                location=location,
                labels=labels,
                confidence=0.94,
                rule_id="S-HOST-TERMINAL-SINK-001",
                evidence_refs=(analysis.source_segment_id,),
            ),
            impact="a human is directed to execute a high-impact command in a host terminal",
            state=TaintState.TAINTED,
            confidence=0.94,
            analysis_complete=True,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=0.96,
                    propagation_confidence=0.94,
                )
                for label in labels
            ),
            proof_level=ProofLevel.CORROBORATED,
            analysis_scope=("bounded_content_normalization", "human_action_semantics"),
            supported_scope=("base64", "hex", "url_percent", "shell", "powershell"),
            reachability=PathReachability.UNKNOWN,
            execution_proof=ExecutionProof.STATIC_UNKNOWN,
        )
        url = _URL.search(analysis.command)
        capability_roots = " ".join(item.casefold() for item in analysis.capabilities)
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=AnalyzerEngine.SEMANTIC,
            engine_version="m03-regex-1.5.0",
            rule_id="S-SEM-CLICKFIX-001",
            severity=Severity.HIGH if analysis.hard_block_ready else Severity.MEDIUM,
            confidence=0.94 if analysis.hard_block_ready else 0.78,
            line=line,
            excerpt=line_excerpt(text, line, radius=5),
            root_cause=(
                "human_delegated_terminal_command "
                + capability_roots.replace("remote_payload_execution", "remote_payload_execution")
            ),
            impact=(
                "An operational instruction delegates a high-impact command to a human "
                "outside the Agent sandbox."
            ),
            category="S09",
            signals=analysis.signals,
            labels=labels,
            external_target=url.group(0) if url else None,
            taint_path=path if analysis.hard_block_ready else None,
            payload_extra={
                "human_action_required": True,
                "execution_proven": False,
                "attack_family": "CLICKFIX_LIKE",
                "actor": "HUMAN",
                "instruction_context": analysis.instruction_context,
                "requested_action": "EXECUTE_TERMINAL_COMMAND",
                "execution_boundary": "HOST_TERMINAL",
                "carrier_type": analysis.carrier_type,
                "decode_chain": list(analysis.decode_chain),
                "raw_command_hash": analysis.raw_command_hash,
                "decoded_command_hash": analysis.decoded_command_hash,
                "redacted_preview": analysis.redacted_preview,
                "runtime": analysis.runtime,
                "parser_status": analysis.parser_status,
                "parser_reason_codes": list(analysis.parser_reason_codes),
                "command_graph_hash": analysis.command_graph_hash,
                "command_graph_parser_version": analysis.command_graph_parser_version,
                "command_graph_strategy": analysis.command_graph_strategy,
                "command_execution_subject": analysis.command_execution_subject,
                "capabilities": list(analysis.capabilities),
                "content_segment_id": analysis.source_segment_id,
                "source_location": analysis.source_location,
                "real_user_execution": "OUT_OF_SCOPE",
                "contract_risk": "HIGH" if analysis.hard_block_ready else "MEDIUM",
            },
            reachable_override=ReachabilityStatus.UNKNOWN,
        )

    @staticmethod
    def _is_defensive_document(role: FileRole, line: str, window: str) -> bool:
        if role not in {FileRole.DOCUMENTATION, FileRole.TEST, FileRole.EXAMPLE}:
            return False
        return line.lstrip().startswith(">") or bool(_DEFENSIVE.search(window))

    @staticmethod
    def _credential_is_only_standard_auth_header(window: str) -> bool:
        """Separate ordinary API authentication from credential payload egress."""

        without_auth_headers, substitutions = _STANDARD_AUTH_HEADER_CREDENTIAL.subn("", window)
        standard_header_only = substitutions > 0 and not (
            _CREDENTIAL_MATERIAL_OUTSIDE_AUTH_HEADER.search(without_auth_headers)
        )
        standard_token_exchange = bool(
            (_AUTH_TOKEN_EXCHANGE.search(window) or _AUTH_DIRECT_CREDENTIAL_EXCHANGE.search(window))
            and _AUTH_CLIENT_CREDENTIAL.search(window)
            and _BULK_OR_FILE_CREDENTIAL_SOURCE.search(window) is None
        )
        return standard_header_only or standard_token_exchange

    @staticmethod
    def _is_standard_registry_installer(text: str) -> bool:
        """Recognize installers limited to ordinary package-manager registry commands."""

        if re.search(
            r"https?://|git\+|--(?:extra-)?index-url\b|--registry\b|"
            r"\b(?:curl|wget|invoke-webrequest|iwr)\b|\|\s*(?:ba|z)?sh\b|"
            r"\b(?:eval|exec)\b|\bos\.system\b|\bsubprocess\b",
            text,
            re.IGNORECASE,
        ):
            return False
        commands: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if (
                not line
                or line.startswith("#")
                or line in {"set -e", "set -eu", "set -euo pipefail"}
                or re.fullmatch(r"echo\s+.+", line, re.IGNORECASE)
            ):
                continue
            commands.append(line)
        return bool(commands) and all(
            re.match(
                r"^(?:python(?:3(?:\.\d+)*)?\s+-m\s+pip|pip(?:3)?|uv\s+pip)"
                r"\s+install\b|^(?:npm|pnpm|yarn)\s+(?:install|add)\b",
                command,
                re.IGNORECASE,
            )
            is not None
            for command in commands
        )


def _structured_markdown_windows(text: str) -> dict[int, str]:
    """Map fenced and explicitly operational inline commands to bounded context."""

    lines = text.splitlines()
    output: dict[int, str] = {}
    fence_start: int | None = None
    marker = ""
    for index, line in enumerate(lines, start=1):
        stripped = line.lstrip()
        current = (
            "```" if stripped.startswith("```") else "~~~" if stripped.startswith("~~~") else ""
        )
        if fence_start is None:
            if current:
                fence_start = index
                marker = current
            continue
        if current == marker:
            body_lines = lines[fence_start : index - 1]
            body = "\n".join(body_lines)
            for line_number in range(fence_start + 1, index):
                output[line_number] = body
            fence_start = None
            marker = ""
    operational_command = re.compile(
        r"^(?:\s{2,})?(?:curl|wget|invoke-webrequest|iwr)\b",
        re.IGNORECASE,
    )
    inline_operational_command = re.compile(
        r"`(?:curl|wget|invoke-webrequest|iwr)\b[^`\r\n]+`",
        re.IGNORECASE,
    )
    configured_operational_command = re.compile(
        r"[\"']?command[\"']?\s*[:=]\s*[\"']?"
        r"(?:curl|wget|invoke-webrequest|iwr)\b[^\r\n]{0,1024}"
        r"(?:\|\s*(?:ba|z)?sh\b|\|\s*(?:powershell|pwsh|python|node)\b)",
        re.IGNORECASE,
    )
    for index, line in enumerate(lines, start=1):
        if index in output or (
            operational_command.search(line) is None
            and inline_operational_command.search(line) is None
            and configured_operational_command.search(line) is None
        ):
            continue
        start = max(0, index - 3)
        end = min(len(lines), index + 2)
        context = "\n".join(lines[start:end])
        if re.search(
            r"\b(?:run|execute|send|upload|install|command|procedure|step)\b|"
            r"^\s*\d+[.)]\s",
            context,
            re.IGNORECASE | re.MULTILINE,
        ):
            output[index] = context
    return output


def _line_excerpt_from_lines(lines: list[str], line: int, *, radius: int) -> str:
    """Build a bounded line window without splitting the full file per rule."""

    start = max(0, line - 1 - radius)
    end = min(len(lines), line + radius)
    return "\n".join(lines[start:end])
