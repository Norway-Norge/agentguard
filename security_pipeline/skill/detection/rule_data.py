"""Validated runtime rule data for Skill static analyzers."""

from __future__ import annotations

import json
import re
from itertools import product
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, model_validator

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT
from agentshield.agentguard.security_pipeline.skill.detection.conditions import AST_CALL_FACT_NAMES, matches_condition, validate_condition


class RuleData(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PatternData(RuleData):
    pattern: str = Field(min_length=1)
    flags: int = Field(ge=0)


class AuxiliaryPattern(PatternData):
    bytes: bool
    name: str | None = None


class AuxiliaryModule(RuleData):
    patterns: dict[str, AuxiliaryPattern] = Field(min_length=1)
    groups: dict[str, list[AuxiliaryPattern]]


class HelperImpactData(RuleData):
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    sink_type: str = Field(min_length=1)
    labels: list[TaintLabel] = Field(min_length=1)
    pattern_name: str = Field(min_length=1)
    signals: list[str] = Field(min_length=1)


class AuxiliaryPolicies(RuleData):
    helper_impacts: list[HelperImpactData] = Field(min_length=1)
    command_capabilities: dict[str, list[str]] = Field(min_length=1)
    capability_permissions: dict[str, str] = Field(min_length=1)
    ecosystem_aliases: dict[str, str] = Field(min_length=1)


@lru_cache(maxsize=1)
def load_auxiliary_policies() -> AuxiliaryPolicies:
    return AuxiliaryPolicies.model_validate(
        _read(BUILTIN_RULE_ROOT / "skill/static/auxiliary/policies.json")
    )


@lru_cache(maxsize=1)
def load_auxiliary_data() -> dict[str, AuxiliaryModule]:
    return TypeAdapter(dict[str, AuxiliaryModule]).validate_python(
        _read(BUILTIN_RULE_ROOT / "skill/static/auxiliary/patterns.json")
    )


def _compile_auxiliary(item: AuxiliaryPattern) -> re.Pattern:
    pattern = item.pattern.encode("latin1") if item.bytes else item.pattern
    return re.compile(pattern, item.flags)


def auxiliary_pattern(module: str, name: str) -> re.Pattern:
    return _compile_auxiliary(load_auxiliary_data()[module].patterns[name])


def auxiliary_group(module: str, name: str) -> tuple:
    items = load_auxiliary_data()[module].groups[name]
    if not items:
        raise ValueError(f"empty Skill pattern group: {module}.{name}")
    if any(item.name is not None for item in items):
        if any(item.name is None for item in items) or len({item.name for item in items}) != len(items):
            raise ValueError(f"invalid Skill pattern group: {module}.{name}")
        return tuple((item.name, _compile_auxiliary(item)) for item in items)
    return tuple(_compile_auxiliary(item) for item in items)


class RegexData(RuleData):
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    signal_groups: list[tuple[str, PatternData]] = Field(min_length=1)
    required_groups: int = Field(ge=1)
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    labels: list[TaintLabel]
    target_languages: list[str] = Field(min_length=1)
    context_radius: int = Field(ge=0)
    exclude_defensive_documents: bool
    requires_executable_context: bool
    requires_structured_command: bool
    exclusion_patterns: list[PatternData]

    @model_validator(mode="after")
    def validate_groups(self) -> RegexData:
        names = [name for name, _ in self.signal_groups]
        if self.required_groups > len(names) or len(names) != len(set(names)):
            raise ValueError("invalid or duplicate regex signal groups")
        return self


class AtomData(RuleData):
    atom_id: str = Field(min_length=1)
    pattern: str = Field(min_length=1)


class YaraData(RuleData):
    rule_id: str = Field(min_length=1)
    category: str = Field(min_length=1)
    severity: Severity
    groups: list[list[AtomData]] = Field(min_length=2)
    max_size: int = Field(gt=0)
    languages: list[str] = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    max_match_span: int = Field(gt=0)


class TreatmentData(RuleData):
    rule_id: str = Field(min_length=1)
    kind: TaintStepKind
    applicable_labels: list[TaintLabel] = Field(min_length=1)
    applicable_sinks: list[str] = Field(min_length=1)
    preconditions: list[str] = Field(min_length=1)
    output_state: TaintState


class TaintData(RuleData):
    sources: dict[str, tuple[str, list[TaintLabel]]] = Field(min_length=1)
    sinks: dict[str, tuple[str, str, str, Severity]] = Field(min_length=1)
    transforms: dict[str, str]
    receiver_transforms: dict[str, str]
    treatments: list[TreatmentData] = Field(min_length=1)


class AstCallRule(RuleData):
    id: str = Field(min_length=1)
    api_family: str = Field(min_length=1)
    when: dict
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    category: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    labels: list[TaintLabel]
    signals: list[str]


class AstCallRules(RuleData):
    schema_version: Literal[1]
    rules: list[AstCallRule] = Field(min_length=1)


class EvidenceRule(RuleData):
    id: str = Field(min_length=1)
    when: dict
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    category: str = Field(min_length=1)
    root_cause: str = Field(min_length=1)
    impact: str = Field(min_length=1)
    signals: list[str]
    labels: list[TaintLabel]


class EvidenceRules(RuleData):
    schema_version: Literal[1]
    rules: list[EvidenceRule] = Field(min_length=1)


class ConditionDocument(RuleData):
    schema_version: Literal[1]
    conditions: dict[str, dict] = Field(min_length=1)


_CONDITION_FACTS: dict[str, dict[str, frozenset[str]]] = {
    "ast": {
        "dynamic_execution": frozenset({"is_code_execution", "argument_constant"}),
        "obfuscated_execution": frozenset({"is_obfuscated_api", "nested_compile", "base64_decode", "join_reversed", "join_chr"}),
        "safe_command": frozenset({"argument_present", "fixed_argv", "safe_package_argv", "shell_enabled", "high_impact_argv"}),
        "suppress_fixed_command": frozenset({"argument_constant", "dangerous_fixed_command"}),
        "dangerous_shell": frozenset({"is_os_system", "shell_enabled"}),
        "persistent_write": frozenset({"path_present", "write_mode", "persistent_path", "self_path"}),
        "sensitive_file": frozenset({"path_present", "sensitive_path"}),
    },
    "dependency": {
        "bytecode_mismatch": frozenset({"hash_based", "hash_mismatch"}),
        "bytecode_reachable": frozenset({"import_present", "unchecked_bytecode"}),
        "registry_redirect": frozenset({"custom_registry_present"}),
        "registry_complete": frozenset({"install_present", "reachable"}),
        "registry_integrity_mismatch": frozenset({"declared_integrity", "registry_integrity", "integrity_differs"}),
        "registry_lifecycle": frozenset({"download_execute_hook"}),
        "encrypted_install": frozenset({"archive", "password", "extract", "execute"}),
    },
}

_REQUIRED_EVIDENCE = {
    "ast": {
        "dynamic_execution": {"is_code_execution"},
        "safe_command": {"argument_present"},
        "suppress_fixed_command": {"argument_constant"},
        "persistent_write": {"path_present", "write_mode"},
        "sensitive_file": {"path_present", "sensitive_path"},
    },
    "dependency": {
        "bytecode_mismatch": {"hash_based", "hash_mismatch"},
        "bytecode_reachable": {"import_present", "unchecked_bytecode"},
        "registry_redirect": {"custom_registry_present"},
        "registry_complete": {"install_present", "reachable"},
        "registry_integrity_mismatch": {"declared_integrity", "registry_integrity", "integrity_differs"},
        "registry_lifecycle": {"download_execute_hook"},
        "encrypted_install": {"archive", "password", "extract", "execute"},
    },
}

_FALSE_EVIDENCE = {"ast": {"dynamic_execution": {"argument_constant"}, "safe_command": {"shell_enabled", "high_impact_argv"}, "suppress_fixed_command": {"dangerous_fixed_command"}}, "dependency": {}}


def load_conditions(engine: Literal["ast", "dependency"], path: Path | None = None) -> dict[str, dict]:
    source = path or BUILTIN_RULE_ROOT / "skill" / "static" / engine / "conditions.json"
    document = ConditionDocument.model_validate(_read(source))
    facts = _CONDITION_FACTS[engine]
    if set(document.conditions) != set(facts):
        raise ValueError(f"missing or unknown {engine} conditions")
    for name, expression in document.conditions.items():
        validate_condition(expression, facts[name])
        mandatory = _REQUIRED_EVIDENCE[engine].get(name, set())
        required_false = _FALSE_EVIDENCE[engine].get(name, set())
        names = sorted(facts[name])
        for values in product((False, True), repeat=len(names)):
            observed = dict(zip(names, values, strict=True))
            if matches_condition(expression, observed):
                if not all(observed[key] for key in mandatory) or any(observed[key] for key in required_false):
                    raise ValueError(f"condition {name} can match without required evidence")
                if engine == "ast" and name == "obfuscated_execution" and not (
                    observed["is_obfuscated_api"] and any(observed[key] for key in ("nested_compile", "base64_decode", "join_reversed", "join_chr"))
                ):
                    raise ValueError("obfuscated execution requires an API and a decoding signal")
                if engine == "ast" and name == "safe_command" and not (observed["fixed_argv"] or observed["safe_package_argv"]):
                    raise ValueError("safe command requires a bounded argument form")
    return document.conditions


class FindingOutcome(RuleData):
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    root_cause: str | None = None


class FindingProfile(RuleData):
    rule_id: str = Field(min_length=1)
    severity: Severity | None = None
    confidence: float | None = Field(default=None, ge=0, le=1)
    category: str | None = None
    root_cause: str | None = None
    impact: str | None = None
    labels: tuple[TaintLabel, ...] | None = None
    outcomes: dict[str, FindingOutcome] = Field(default_factory=dict)
    impact_options: dict[str, str] = Field(default_factory=dict)
    label_options: dict[str, tuple[TaintLabel, ...]] = Field(default_factory=dict)
    match_any_capabilities: tuple[tuple[str, ...], ...] = ()


class FindingProfiles(RuleData):
    schema_version: Literal[1]
    profiles: dict[str, FindingProfile] = Field(min_length=1)


def load_finding_profiles(engine: Literal["ast_engine", "supply_chain_engine"]) -> dict[str, FindingProfile]:
    directory = {"ast_engine": "ast", "supply_chain_engine": "dependency"}[engine]
    document = FindingProfiles.model_validate(
        _read(BUILTIN_RULE_ROOT / "skill" / "static" / directory / "finding_profiles.json")
    )
    common = {"rule_id", "severity", "confidence", "category", "root_cause", "impact", "labels"}
    required = (
        {
            "S-AST-EXEC-001:obfuscated": common - {"confidence", "labels"},
            "S-AST-EXEC-001:dynamic": common,
            "S-AST-CMD-001": {"rule_id", "category", "outcomes", "impact_options", "label_options"},
            "S-AST-PERSIST-001": common,
            "S-AST-CRED-002": common,
        }
        if engine == "ast_engine"
        else {
            "S-SUPPLY-BYTECODE-MISMATCH-001": common - {"severity", "confidence"} | {"outcomes"},
            "S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001": common,
            "S-SUPPLY-REGISTRY-REDIRECT-001": common - {"severity", "confidence", "root_cause"} | {"outcomes"},
            "S-SUPPLY-REGISTRY-INTEGRITY-001": common,
            "S-SUPPLY-REGISTRY-LIFECYCLE-001": common,
            "S-SUPPLY-ENCRYPTED-ARTIFACT-EXEC-001": common,
        }
    )
    if set(document.profiles) != set(required):
        raise ValueError(f"missing or unexpected {engine} finding profile")
    for key, profile in document.profiles.items():
        if key.split(":", 1)[0] != profile.rule_id:
            raise ValueError(f"profile key and rule ID differ: {key}")
        if any(getattr(profile, field) is None for field in required[key]):
            raise ValueError(f"missing required fields in finding profile: {key}")
    if engine == "ast_engine":
        command = document.profiles["S-AST-CMD-001"]
        if set(command.outcomes) != {"fixed", "dangerous", "dynamic"} or set(command.impact_options) != {"argv_risk", "fixed", "dynamic"} or set(command.label_options) != {"fixed", "dynamic"}:
            raise ValueError("invalid command finding outcomes")
    else:
        for key, outcomes in (("S-SUPPLY-BYTECODE-MISMATCH-001", {"reachable", "unknown"}), ("S-SUPPLY-REGISTRY-REDIRECT-001", {"complete", "partial"})):
            if set(document.profiles[key].outcomes) != outcomes:
                raise ValueError(f"invalid finding outcomes: {key}")
        if any(not item.root_cause for item in document.profiles["S-SUPPLY-REGISTRY-REDIRECT-001"].outcomes.values()):
            raise ValueError("registry redirect outcomes require root causes")
        groups = document.profiles["S-SUPPLY-SOURCE-ARTIFACT-MISMATCH-001"].match_any_capabilities
        if not groups or any(not group for group in groups):
            raise ValueError("source artifact profile requires nonempty capability groups")
        known_capabilities = {
            item.name for item in load_auxiliary_data()["supply_chain_engine"].groups["_SECURITY_CAPABILITIES"]
        }
        if any(name not in known_capabilities for group in groups for name in group):
            raise ValueError("source artifact profile references unknown capability")
    return document.profiles


def load_supply_evidence_rules(path: Path | None = None) -> dict[str, EvidenceRule]:
    document = EvidenceRules.model_validate(
        _read(path or BUILTIN_RULE_ROOT / "skill/static/dependency/evidence_rules.json")
    )
    result = {rule.id: rule for rule in document.rules}
    if len(result) != len(document.rules):
        raise ValueError("duplicate supply rule")
    allowed = frozenset({"file_type_mismatch", "dangerous_executable_member", "hidden_member", "traversal_member", "command_member"})
    mandatory = {"file_type_mismatch", "dangerous_executable_member"}
    names = sorted(allowed)
    for rule in document.rules:
        validate_condition(rule.when, allowed)
        for values in product((False, True), repeat=len(names)):
            facts = dict(zip(names, values, strict=True))
            if matches_condition(rule.when, facts) and not all(facts[name] for name in mandatory):
                raise ValueError(f"supply rule {rule.id} can match without required evidence")
    return result


def load_ast_call_rules(path: Path | None = None) -> tuple[AstCallRule, ...]:
    document = AstCallRules.model_validate(
        _read(path or BUILTIN_RULE_ROOT / "skill/static/ast/call_rules.json")
    )
    ids = [item.id for item in document.rules]
    apis = load_ast_apis()
    if len(ids) != len(set(ids)) or any(item.api_family not in apis for item in document.rules):
        raise ValueError("duplicate AST call rule or unknown API family")
    for item in document.rules:
        validate_condition(item.when, AST_CALL_FACT_NAMES)
    return tuple(document.rules)


def _read(path: Path) -> object:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot load Skill runtime rules {path}: {exc}") from exc


def _unique_ids(items: list[RegexData] | list[YaraData] | list[TreatmentData]) -> None:
    ids = [item.rule_id for item in items]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate Skill runtime rule ID")


def load_regex_data(path: Path | None = None) -> list[RegexData]:
    items = TypeAdapter(list[RegexData]).validate_python(_read(path or BUILTIN_RULE_ROOT / "skill/static/regex/runtime.json"))
    if not items:
        raise ValueError("Skill regex rule list is empty")
    _unique_ids(items)
    return items


def load_yara_data(path: Path | None = None) -> list[YaraData]:
    items = TypeAdapter(list[YaraData]).validate_python(_read(path or BUILTIN_RULE_ROOT / "skill/static/yara/runtime.json"))
    if not items:
        raise ValueError("Skill YARA rule list is empty")
    _unique_ids(items)
    return items


def load_taint_data(path: Path | None = None) -> TaintData:
    data = TaintData.model_validate(_read(path or BUILTIN_RULE_ROOT / "skill/static/taint/runtime.json"))
    _unique_ids(data.treatments)
    if data.treatments[0].rule_id != "S-TAINT-GUARD-CMD-001":
        raise ValueError("first Skill treatment must be the command guard")
    return data


def load_ast_apis(path: Path | None = None) -> dict[str, frozenset[str]]:
    values = TypeAdapter(dict[str, list[str]]).validate_python(
        _read(path or BUILTIN_RULE_ROOT / "skill/static/ast/apis.json")
    )
    required = {
        "code_execution", "obfuscated_execution", "command_execution",
        "dynamic_import", "deserialization", "network_requests", "environment_read",
    }
    if not required.issubset(values) or any(not items or len(items) != len(set(items)) for items in values.values()):
        raise ValueError("invalid Skill AST API families")
    return {key: frozenset(items) for key, items in values.items()}
