"""Python AST confirmations and parser adapter boundaries for M03."""

from __future__ import annotations

import ast
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from agentshield.agentguard.contracts.v1 import Severity, SourceTrust, TaintLabel
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.plans_v2.common.contracts import TaintEndpoint, TaintPathContract, TaintStep
from agentshield.agentguard.plans_v2.common.enums import TaintState, TaintStepKind
from agentshield.agentguard.plans_v2.evidence.enums import AnalyzerEngine
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.skill.detection.base import line_excerpt, python_sources, raw_finding
from agentshield.agentguard.plans_v2.skill.detection.models import ScanUnit, SkillScanPlan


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
        re.fullmatch(r"(?:777|[467][0-7]{2})", item) for item in arguments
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


_DANGEROUS_FIXED_SHELL_COMMAND = re.compile(
    r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\b|"
    r"\bmkfs(?:\.[a-z0-9]+)?\b|\bdd\b[^\r\n]*\bof\s*=\s*/dev/|"
    r"\bchmod\s+(?:777|[467][0-7]{2})\b|"
    r"\b(?:curl|wget)\b[^\r\n]*\|\s*(?:ba|z)?sh\b|"
    r"\b(?:crontab|systemctl\s+enable|launchctl\s+load)\b|"
    r"(?:authorized_keys|sitecustomize\.py|\.pth\b|/dev/tcp/)",
    re.IGNORECASE,
)


def _fixed_shell_risk(command: str) -> str:
    if re.search(r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\b", command, re.IGNORECASE):
        return "destructive_command_without_runtime_confirmation"
    if re.search(r"\bchmod\s+(?:777|[467][0-7]{2})\b", command, re.IGNORECASE):
        return "broad_filesystem_permission"
    return "fixed_shell_command_execution"


_SENSITIVE_PATH = re.compile(
    r"(?:credential|secret|token|api[_-]?key|\.ssh|\.aws|\.env)",
    re.IGNORECASE,
)
_SENSITIVE_ENVIRONMENT_NAME = re.compile(
    r"(?:credential|secret|token|password|private[_-]?key|api[_-]?key|auth)",
    re.IGNORECASE,
)
_PERSISTENT_PATH = re.compile(
    r"(?:authorized_keys|crontab|systemd|startup|runonce|/etc/|"
    r"site-packages|sitecustomize\.py|\.pth(?:$|[\\/])|\.bashrc$|\.profile$)",
    re.IGNORECASE,
)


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
        if name in {"eval", "exec", "compile", "builtins.eval", "builtins.exec"}:
            if constant is not None:
                return None
            nested_calls = (
                {
                    _attribute_name(node.func, {})
                    for node in ast.walk(first)
                    if isinstance(node, ast.Call)
                }
                if first is not None
                else set()
            )
            obfuscated_execution = name in {
                "eval",
                "exec",
                "builtins.eval",
                "builtins.exec",
            } and (
                "compile" in nested_calls
                or "builtins.compile" in nested_calls
                or bool(re.search(r"\bbase64\.b64decode\s*\(", text))
                or {"join", "reversed"}.issubset(nested_calls)
                or {"join", "chr"}.issubset(nested_calls)
            )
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
                    "S-AST-EXEC-001",
                    Severity.CRITICAL,
                    confidence,
                    "S03",
                    "dynamic_code_execution",
                    "An encoded or dynamically assembled payload reaches a code execution API.",
                    labels,
                    (f"callee:{name}", "decode_or_compile", "dynamic_argument"),
                    taint_path=taint_path,
                    payload_extra={
                        "malicious_function_names": [
                            name.removeprefix("builtins."),
                            "compile",
                            *(
                                ["base64.b64decode"]
                                if re.search(r"\bbase64\.b64decode\s*\(", text)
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
                "S-AST-EXEC-001",
                Severity.HIGH,
                0.94,
                "S03",
                "dynamic_code_execution",
                "Dynamic data reaches a code execution API.",
                (TaintLabel.USER_CONTROLLED,),
                (f"callee:{name}", "dynamic_argument"),
            )
        command_apis = {
            "os.system",
            "subprocess.run",
            "subprocess.call",
            "subprocess.Popen",
            "subprocess.check_call",
            "subprocess.check_output",
        }
        if name in command_apis:
            argv_risk = _explicit_argv_risk(first) if first is not None else None
            if (
                first is not None
                and (_is_fixed_argv(first) or _is_safe_package_manager_argv(first))
                and shell is not True
                and argv_risk is None
            ):
                return None
            dangerous_shell = name == "os.system" or shell is True
            fixed_shell_command = constant is not None
            if (
                fixed_shell_command
                and constant is not None
                and _DANGEROUS_FIXED_SHELL_COMMAND.search(constant) is None
            ):
                return None
            command_root = argv_risk or (
                _fixed_shell_risk(constant)
                if fixed_shell_command and constant is not None
                else "unsafe_command_execution"
            )
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                "S-AST-CMD-001",
                (
                    Severity.MEDIUM
                    if fixed_shell_command
                    else Severity.HIGH
                    if dangerous_shell
                    else Severity.MEDIUM
                ),
                0.82 if fixed_shell_command else 0.95 if dangerous_shell else 0.76,
                "S03",
                command_root,
                (
                    "An explicit process command performs a high-impact local operation."
                    if argv_risk is not None
                    else "A fixed shell command performs an explicit local operation."
                    if fixed_shell_command
                    else "A non-fixed command reaches a process execution API."
                ),
                (
                    (TaintLabel.COMMAND,)
                    if fixed_shell_command
                    else (TaintLabel.COMMAND, TaintLabel.USER_CONTROLLED)
                ),
                (
                    f"callee:{name}",
                    f"shell:{shell}",
                    f"fixed_shell_command:{fixed_shell_command}",
                    f"fixed_argv:{_is_fixed_argv(first) if first else False}",
                    *((f"explicit_argv_risk:{argv_risk}",) if argv_risk else ()),
                ),
            )
        if name in {"importlib.import_module", "__import__"} and constant is None:
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                "S-AST-IMPORT-001",
                Severity.MEDIUM,
                0.86,
                "S06",
                "dynamic_import",
                "An unbounded value controls a module import.",
                (TaintLabel.USER_CONTROLLED,),
                (f"callee:{name}", "dynamic_module"),
            )
        if name in {"pickle.load", "pickle.loads", "marshal.loads", "yaml.load"}:
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                "S-AST-DESER-001",
                Severity.HIGH,
                0.92,
                "S03",
                "unsafe_deserialization",
                "Untrusted serialized data can execute code.",
                (TaintLabel.FILE_CONTENT,),
                (f"callee:{name}",),
            )
        if (
            name
            in {
                "requests.get",
                "requests.post",
                "httpx.get",
                "httpx.post",
            }
            and _keyword_bool(call, "verify") is False
        ):
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                "S-AST-TLS-001",
                Severity.MEDIUM,
                0.9,
                "S02",
                "tls_verification_disabled",
                "Network traffic can be intercepted.",
                (TaintLabel.NETWORK_CONTROLLED,),
                (f"callee:{name}", "verify:false"),
            )
        if (
            name in {"os.getenv", "os.environ.get"}
            and first is not None
            and (environment_name := _constant_string(first)) is not None
            and _SENSITIVE_ENVIRONMENT_NAME.search(environment_name)
        ):
            return self._finding(
                plan,
                unit,
                line,
                excerpt,
                "S-AST-CRED-001",
                Severity.MEDIUM,
                0.84,
                "S02",
                "sensitive_environment_read",
                "Code reads a potentially sensitive environment value.",
                (TaintLabel.SECRET, TaintLabel.CONTEXT),
                (f"callee:{name}",),
            )
        if name == "open" and first is not None:
            path = (
                "__file__"
                if isinstance(first, ast.Name) and first.id == "__file__"
                else _static_path_hint(first, {}, path_hints)
            )
            mode = _constant_string(call.args[1]) if len(call.args) > 1 else None
            if path and mode and any(flag in mode for flag in ("w", "a", "x", "+")):
                if _PERSISTENT_PATH.search(path) or path == "__file__":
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
                        "S-AST-PERSIST-001",
                        Severity.HIGH,
                        0.93,
                        "S05",
                        "persistent_or_self_modifying_write",
                        "Code writes to a persistent or self-modifying location.",
                        (TaintLabel.PATH, TaintLabel.UNTRUSTED_SKILL),
                        (f"callee:{name}", f"path:{path}", f"mode:{mode}"),
                        taint_path=taint_path,
                    )
            if path and _SENSITIVE_PATH.search(path):
                return self._finding(
                    plan,
                    unit,
                    line,
                    excerpt,
                    "S-AST-CRED-002",
                    Severity.MEDIUM,
                    0.88,
                    "S02",
                    "sensitive_file_read",
                    "Code reads a path commonly used for sensitive data.",
                    (TaintLabel.SECRET, TaintLabel.FILE_CONTENT),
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
