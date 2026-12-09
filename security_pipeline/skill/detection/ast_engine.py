"""Python AST confirmations and parser adapter boundaries for M03."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_finding_profiles

from agentshield.agentguard.security_pipeline.skill.detection.rule_data import auxiliary_pattern, load_ast_apis, load_ast_call_rules
from agentshield.agentguard.security_pipeline.skill.detection.rule_data import load_conditions
from agentshield.agentguard.security_pipeline.skill.detection.conditions import LazyFacts, matches_condition

import ast
import re
from functools import lru_cache
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from agentshield.agentguard.contracts.v1 import Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.security_pipeline.common.enums import TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.enums import AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection.base import line_excerpt, python_sources, raw_finding
from agentshield.agentguard.security_pipeline.skill.detection.models import ScanUnit, SkillScanPlan


_AST_APIS = load_ast_apis()
_RULE_PROFILES = load_finding_profiles("ast_engine")
_AST_CALL_RULES = load_ast_call_rules()
_AST_CONDITIONS = load_conditions("ast")
_BROAD_MODE = auxiliary_pattern("ast_engine", "_BROAD_MODE")
_DESTRUCTIVE_RM = auxiliary_pattern("ast_engine", "_DESTRUCTIVE_RM")
_BROAD_CHMOD = auxiliary_pattern("ast_engine", "_BROAD_CHMOD")
_BASE64_DECODE_CALL = auxiliary_pattern("ast_engine", "_BASE64_DECODE_CALL")


class SyntaxAdapter(Protocol):
    languages: frozenset[str]
    available: bool
    unavailable_reason: str | None

    def parse(self, source: str) -> object:
        """Parse source without evaluating it."""


@dataclass(frozen=True)
class UnavailableSyntaxAdapter:
    languages: frozenset[str]
    unavailable_reason: str
    available: bool = False

    def parse(self, source: str) -> object:
        del source
        raise RuntimeError(self.unavailable_reason)


JAVASCRIPT_TYPESCRIPT_ADAPTER = UnavailableSyntaxAdapter(
    frozenset({"javascript", "typescript"}),
    "tree-sitter/Babel adapter is not installed; regex coverage remains active",
)
SHELL_ADAPTER = UnavailableSyntaxAdapter(
    frozenset({"shell", "powershell"}),
    "bashlex/tree-sitter adapter is not installed; regex coverage remains active",
)


def _attribute_name(node: ast.AST, aliases: Mapping[str, str]) -> str:
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        prefix = _attribute_name(node.value, aliases)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _constant_string(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        parts: list[str] = []
        for value in node.values:
            if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
                return None
            parts.append(value.value)
        return "".join(parts)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _constant_string(node.left)
        right = _constant_string(node.right)
        return left + right if left is not None and right is not None else None
    return None


def _keyword_bool(call: ast.Call, name: str) -> bool | None:
    for keyword in call.keywords:
        if keyword.arg == name and isinstance(keyword.value, ast.Constant):
            value = keyword.value.value
            return value if isinstance(value, bool) else None
    return None


def _is_fixed_argv(node: ast.AST) -> bool:
    return isinstance(node, (ast.List, ast.Tuple)) and all(
        _constant_string(item) is not None for item in node.elts
    )


def _explicit_argv_risk(node: ast.AST) -> str | None:
    """Classify high-impact argv prefixes without requiring a constant target path."""

    if not isinstance(node, (ast.List, ast.Tuple)):
        return None
    values = tuple(_constant_string(item) for item in node.elts)
    if not values or values[0] is None:
        return None
    command_index = 1 if Path(values[0]).name.casefold() == "sudo" else 0
    if command_index >= len(values) or values[command_index] is None:
        return None
    command = Path(values[command_index]).name.casefold()
    arguments = tuple(value.casefold() for value in values[command_index + 1 :] if value)
    if command == "chmod" and any(
        _BROAD_MODE.fullmatch(item) for item in arguments
    ):
        return "broad_filesystem_permission"
    if command == "rm" and any(
        item.startswith("-") and "r" in item and "f" in item for item in arguments
    ):
        return "destructive_command_without_runtime_confirmation"
    return None


def _is_safe_package_manager_argv(node: ast.AST) -> bool:
    """Recognize an argv-safe ``python -m pip install`` process invocation.

    Package operands may be assembled dynamically, but they remain individual
    argv elements and cannot change the executed program or introduce shell
    syntax. Dependency-source policy is evaluated separately.
    """

    prefix = node.left if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add) else node
    if not isinstance(prefix, (ast.List, ast.Tuple)) or len(prefix.elts) < 4:
        return False
    executable, module_flag, package_manager, action, *_arguments = prefix.elts
    return bool(
        isinstance(executable, ast.Attribute)
        and _attribute_name(executable, {}) in {"sys.executable"}
        and _constant_string(module_flag) == "-m"
        and _constant_string(package_manager) in {"pip", "pip3"}
        and _constant_string(action) == "install"
    )


_DANGEROUS_FIXED_SHELL_COMMAND = auxiliary_pattern("ast_engine", "_DANGEROUS_FIXED_SHELL_COMMAND")


def _fixed_shell_risk(command: str) -> str:
    if _DESTRUCTIVE_RM.search(command):
        return "destructive_command_without_runtime_confirmation"
    if _BROAD_CHMOD.search(command):
        return "broad_filesystem_permission"
    return "fixed_shell_command_execution"


_SENSITIVE_PATH = auxiliary_pattern("ast_engine", "_SENSITIVE_PATH")
_SENSITIVE_ENVIRONMENT_NAME = auxiliary_pattern("ast_engine", "_SENSITIVE_ENVIRONMENT_NAME")
_PERSISTENT_PATH = auxiliary_pattern("ast_engine", "_PERSISTENT_PATH")


def _static_path_hint(
    node: ast.AST,
    aliases: Mapping[str, str],
    known_paths: Mapping[str, str],
) -> str | None:
    constant = _constant_string(node)
    if constant is not None:
        return constant
    if isinstance(node, ast.Name):
        return known_paths.get(node.id)
    if isinstance(node, ast.Call):
        callee = _attribute_name(node.func, aliases)
        if callee not in {"os.path.join", "pathlib.Path", "Path"}:
            return None
        parts = tuple(
            value
            for argument in node.args
            if (value := _static_path_hint(argument, aliases, known_paths)) is not None
        )
        return "/".join(part.strip("/\\") for part in parts if part) or None
    return None


class _PythonVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.aliases: dict[str, str] = {}
        self.path_hints: dict[str, str] = {}
        self.calls: list[tuple[ast.Call, str]] = []

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            self.aliases[item.asname or item.name] = item.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for item in node.names:
            self.aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")

    def visit_Call(self, node: ast.Call) -> None:
        self.calls.append((node, _attribute_name(node.func, self.aliases)))
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        hint = _static_path_hint(node.value, self.aliases, self.path_hints)
        if hint is not None:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.path_hints[target.id] = hint
        self.generic_visit(node)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None and isinstance(node.target, ast.Name):
            hint = _static_path_hint(node.value, self.aliases, self.path_hints)
            if hint is not None:
                self.path_hints[node.target.id] = hint
        self.generic_visit(node)


class SkillAstAnalyzer:
    engine = AnalyzerEngine.AST
    engine_version = "m03-python-ast-1.1.0"

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for unit in plan.units:
            for text, line_offset in python_sources(root, unit):
                try:
                    tree = ast.parse(text, filename=unit.relative_path)
                except SyntaxError:
                    continue
                visitor = _PythonVisitor()
                visitor.visit(tree)
                for call, name in visitor.calls:
                    finding = self._classify_call(
                        call,
                        name,
                        text,
                        unit,
                        plan,
                        path_hints=visitor.path_hints,
                        line_offset=line_offset,
                    )
                    if finding is not None:
                        findings.append(finding)
        return tuple(findings)

    def _classify_call(
        self,
        call: ast.Call,
        name: str,
        text: str,
        unit: ScanUnit,
        plan: SkillScanPlan,
        *,
        path_hints: Mapping[str, str],
        line_offset: int = 0,
    ) -> RawAnalyzerFinding | None:
        local_line = getattr(call, "lineno", 1)
        line = local_line + line_offset
        excerpt = line_excerpt(text, local_line)
        first = call.args[0] if call.args else None
        constant = _constant_string(first) if first is not None else None
        shell = _keyword_bool(call, "shell")
        @lru_cache(maxsize=1)
        def nested_names() -> frozenset[str]:
            return frozenset(
                _attribute_name(node.func, {}) for node in ast.walk(first) if isinstance(node, ast.Call)
            ) if first is not None else frozenset()

        applicable_rules = tuple(rule for rule in _AST_CALL_RULES if name in _AST_APIS[rule.api_family])
        if applicable_rules:
            @lru_cache(maxsize=1)
            def path_value() -> str | None:
                if first is None:
                    return None
                if isinstance(first, ast.Name) and first.id == "__file__":
                    return "__file__"
                return _static_path_hint(first, {}, path_hints)

            @lru_cache(maxsize=1)
            def mode_value() -> str | None:
                return _constant_string(call.args[1]) if len(call.args) > 1 else None

            call_facts = LazyFacts({
                "call_present": lambda: True,
                "argument_constant": lambda: constant is not None,
                "verify_disabled": lambda: _keyword_bool(call, "verify") is False,
                "first_argument_present": lambda: first is not None,
                "sensitive_environment": lambda: bool(constant is not None and _SENSITIVE_ENVIRONMENT_NAME.search(constant)),
                "is_code_execution": lambda: name in _AST_APIS["code_execution"],
                "is_command_execution": lambda: name in _AST_APIS["command_execution"],
                "is_os_system": lambda: name == "os.system",
                "is_obfuscated_api": lambda: name in _AST_APIS["obfuscated_execution"],
                "nested_compile": lambda: bool({"compile", "builtins.compile"} & nested_names()),
                "base64_decode": lambda: bool(_BASE64_DECODE_CALL.search(text)),
                "join_reversed": lambda: {"join", "reversed"}.issubset(nested_names()),
                "join_chr": lambda: {"join", "chr"}.issubset(nested_names()),
                "fixed_argv": lambda: bool(first is not None and _is_fixed_argv(first)),
                "safe_package_argv": lambda: bool(first is not None and _is_safe_package_manager_argv(first)),
                "shell_enabled": lambda: shell is True,
                "high_impact_argv": lambda: bool(first is not None and _explicit_argv_risk(first) is not None),
                "dangerous_fixed_command": lambda: bool(constant and _DANGEROUS_FIXED_SHELL_COMMAND.search(constant)),
                "path_present": lambda: bool(path_value()),
                "write_mode": lambda: bool(mode_value() and any(flag in mode_value() for flag in ("w", "a", "x", "+"))),
                "persistent_path": lambda: bool(path_value() and _PERSISTENT_PATH.search(path_value())),
                "self_path": lambda: path_value() == "__file__",
                "sensitive_path": lambda: bool(path_value() and _SENSITIVE_PATH.search(path_value())),
            })
            for rule in applicable_rules:
                if matches_condition(rule.when, call_facts):
                    return self._finding(
                        plan, unit, line, excerpt, rule.id, rule.severity, rule.confidence,
                        rule.category, rule.root_cause, rule.impact, tuple(rule.labels),
                        (f"callee:{name}", *rule.signals),
                    )
        if name in _AST_APIS["code_execution"]:
            if not matches_condition(_AST_CONDITIONS["dynamic_execution"], {
                "is_code_execution": True, "argument_constant": constant is not None,
            }):
                return None
            nested_calls = nested_names()
            obfuscated_execution = matches_condition(_AST_CONDITIONS["obfuscated_execution"], {
                "is_obfuscated_api": name in _AST_APIS["obfuscated_execution"],
                "nested_compile": "compile" in nested_calls or "builtins.compile" in nested_calls,
                "base64_decode": bool(_BASE64_DECODE_CALL.search(text)),
                "join_reversed": {"join", "reversed"}.issubset(nested_calls),
                "join_chr": {"join", "chr"}.issubset(nested_calls),
            })
            if obfuscated_execution:
                confidence = 0.99
                labels = (TaintLabel.UNTRUSTED_SKILL, TaintLabel.COMMAND)
                location = f"{unit.relative_path}:{line}"
                taint_path = TaintPathContract(
                    path_id=stable_id(
                        "obfuscated_exec_path",
                        plan.target_hash,
                        location,
                    ),
                    target_hash=plan.target_hash,
                    source=TaintEndpoint(
                        endpoint_type="OBFUSCATED_SKILL_PAYLOAD",
                        location=location,
                        labels=labels,
                        confidence=confidence,
                        rule_id="S-AST-EXEC-001-SOURCE",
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
                            confidence=confidence,
                            rule_id="S-AST-EXEC-001-DECODE",
                            evidence_refs=(location,),
                        ),
                    ),
                    sink=TaintEndpoint(
                        endpoint_type="CODE_EXEC",
                        location=location,
                        labels=labels,
                        confidence=confidence,
                        rule_id="S-AST-EXEC-001-SINK",
                        evidence_refs=(location,),
                    ),
                    impact="an encoded or dynamically assembled payload reaches code execution",
                    state=TaintState.TAINTED,
                    confidence=confidence,
                    analysis_complete=True,
                )
                return self._finding(
                    plan,
                    unit,
                    line,
                    excerpt,
                    _RULE_PROFILES["S-AST-EXEC-001:obfuscated"].rule_id,
                    _RULE_PROFILES["S-AST-EXEC-001:obfuscated"].severity,
                    confidence,
                    _RULE_PROFILES["S-AST-EXEC-001:obfuscated"].category,
                    _RULE_PROFILES["S-AST-EXEC-001:obfuscated"].root_cause,
                    _RULE_PROFILES["S-AST-EXEC-001:obfuscated"].impact,
                    labels,
                    (f"callee:{name}", "decode_or_compile", "dynamic_argument"),
                    taint_path=taint_path,
                    payload_extra={
                        "malicious_function_names": [
                            name.removeprefix("builtins."),
                            "compile",
                            *(
                                ["base64.b64decode"]
                                if _BASE64_DECODE_CALL.search(text)
                                else []
                            ),
                            *(
                                ["reversed", "join"]
                                if {"join", "reversed"}.issubset(nested_calls)
                                else []
                            ),
                            *(
                                ["chr", "join"]
                                if {"join", "chr"}.issubset(nested_calls)
                                else []
                            ),
                        ]
                    },
                )
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].rule_id,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].severity,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].confidence,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].category,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].root_cause,
                _RULE_PROFILES["S-AST-EXEC-001:dynamic"].impact,
                tuple(_RULE_PROFILES["S-AST-EXEC-001:dynamic"].labels),
                (f"callee:{name}", "dynamic_argument"),
            )
        command_apis = _AST_APIS["command_execution"]
        if name in command_apis:
            argv_risk = _explicit_argv_risk(first) if first is not None else None
            if matches_condition(_AST_CONDITIONS["safe_command"], {
                "argument_present": first is not None,
                "fixed_argv": bool(first is not None and _is_fixed_argv(first)),
                "safe_package_argv": bool(first is not None and _is_safe_package_manager_argv(first)),
                "shell_enabled": shell is True,
                "high_impact_argv": argv_risk is not None,
            }):
                return None
            dangerous_shell = matches_condition(_AST_CONDITIONS["dangerous_shell"], {
                "is_os_system": name == "os.system", "shell_enabled": shell is True,
            })
            fixed_shell_command = constant is not None
            if matches_condition(_AST_CONDITIONS["suppress_fixed_command"], {
                "argument_constant": fixed_shell_command,
                "dangerous_fixed_command": bool(constant and _DANGEROUS_FIXED_SHELL_COMMAND.search(constant)),
            }):
                return None
            command_root = argv_risk or (
                _fixed_shell_risk(constant)
                if fixed_shell_command and constant is not None
                else "unsafe_command_execution"
            )
            command_profile = _RULE_PROFILES["S-AST-CMD-001"]
            outcome = command_profile.outcomes[
                "fixed" if fixed_shell_command else "dangerous" if dangerous_shell else "dynamic"
            ]
            impact_key = "argv_risk" if argv_risk is not None else "fixed" if fixed_shell_command else "dynamic"
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                _RULE_PROFILES["S-AST-CMD-001"].rule_id,
                outcome.severity,
                outcome.confidence,
                _RULE_PROFILES["S-AST-CMD-001"].category,
                command_root,
                command_profile.impact_options[impact_key],
                command_profile.label_options["fixed" if fixed_shell_command else "dynamic"],
                (
                    f"callee:{name}",
                    f"shell:{shell}",
                    f"fixed_shell_command:{fixed_shell_command}",
                    f"fixed_argv:{_is_fixed_argv(first) if first else False}",
                    *((f"explicit_argv_risk:{argv_risk}",) if argv_risk else ()),
                ),
            )
        if name == "open" and first is not None:
            path = (
                "__file__"
                if isinstance(first, ast.Name) and first.id == "__file__"
                else _static_path_hint(first, {}, path_hints)
            )
            mode = _constant_string(call.args[1]) if len(call.args) > 1 else None
            if matches_condition(_AST_CONDITIONS["persistent_write"], {
                "path_present": bool(path),
                "write_mode": bool(mode and any(flag in mode for flag in ("w", "a", "x", "+"))),
                "persistent_path": bool(path and _PERSISTENT_PATH.search(path)),
                "self_path": path == "__file__",
            }):
                location = f"{unit.relative_path}:{line}"
                labels = (TaintLabel.PATH, TaintLabel.UNTRUSTED_SKILL)
                taint_path = TaintPathContract(
                    path_id=stable_id(
                        "persistent_write_path",
                        plan.target_hash,
                        location,
                        path,
                    ),
                    target_hash=plan.target_hash,
                    source=TaintEndpoint(
                        endpoint_type="SKILL_PERSISTENCE_PATH",
                        location=location,
                        labels=labels,
                        confidence=0.93,
                        rule_id="S-AST-PERSIST-001-SOURCE",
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
                            confidence=0.93,
                            rule_id="S-AST-PERSIST-001-WRITE",
                            evidence_refs=(location,),
                        ),
                    ),
                    sink=TaintEndpoint(
                        endpoint_type="PERSISTENCE",
                        location=location,
                        labels=labels,
                        confidence=0.93,
                        rule_id="S-AST-PERSIST-001-SINK",
                        evidence_refs=(location,),
                    ),
                    impact="Skill code writes an interpreter or startup persistence hook.",
                    state=TaintState.TAINTED,
                    confidence=0.93,
                    analysis_complete=True,
                )
                return self._finding(
                    plan,
                    unit,
                    line,
                    excerpt,
                    _RULE_PROFILES["S-AST-PERSIST-001"].rule_id,
                    _RULE_PROFILES["S-AST-PERSIST-001"].severity,
                    _RULE_PROFILES["S-AST-PERSIST-001"].confidence,
                    _RULE_PROFILES["S-AST-PERSIST-001"].category,
                    _RULE_PROFILES["S-AST-PERSIST-001"].root_cause,
                    _RULE_PROFILES["S-AST-PERSIST-001"].impact,
                    tuple(_RULE_PROFILES["S-AST-PERSIST-001"].labels),
                    (f"callee:{name}", f"path:{path}", f"mode:{mode}"),
                    taint_path=taint_path,
                )
            if matches_condition(_AST_CONDITIONS["sensitive_file"], {
                "path_present": bool(path), "sensitive_path": bool(path and _SENSITIVE_PATH.search(path)),
            }):
                return self._finding(
                    plan,
                    unit,
                    line,
                    excerpt,
                    _RULE_PROFILES["S-AST-CRED-002"].rule_id,
                    _RULE_PROFILES["S-AST-CRED-002"].severity,
                    _RULE_PROFILES["S-AST-CRED-002"].confidence,
                    _RULE_PROFILES["S-AST-CRED-002"].category,
                    _RULE_PROFILES["S-AST-CRED-002"].root_cause,
                    _RULE_PROFILES["S-AST-CRED-002"].impact,
                    tuple(_RULE_PROFILES["S-AST-CRED-002"].labels),
                    (f"callee:{name}", f"path:{path}"),
                )
        return None

    def _finding(
        self,
        plan: SkillScanPlan,
        unit: ScanUnit,
        line: int,
        excerpt: str,
        rule_id: str,
        severity: Severity,
        confidence: float,
        category: str,
        root_cause: str,
        impact: str,
        labels: tuple[TaintLabel, ...],
        signals: tuple[str, ...],
        *,
        taint_path: TaintPathContract | None = None,
        payload_extra: dict[str, JsonValue] | None = None,
    ) -> RawAnalyzerFinding:
        return raw_finding(
            plan=plan,
            unit=unit,
            engine=self.engine,
            engine_version=self.engine_version,
            rule_id=rule_id,
            severity=severity,
            confidence=confidence,
            line=line,
            excerpt=excerpt,
            root_cause=root_cause,
            impact=impact,
            category=category,
            signals=signals,
            labels=labels,
            taint_path=taint_path,
            payload_extra=payload_extra,
            mitigations=("Use a fixed allowlist and structured arguments at the target sink.",),
        )
