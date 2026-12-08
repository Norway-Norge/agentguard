"""Bounded constant decoding and embedded-payload data-flow analysis."""

from __future__ import annotations

import ast
import base64
import binascii
import hashlib
from dataclasses import dataclass

from agentshield.agentguard.contracts.v1 import Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    ExecutionProof,
    PathReachability,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.skill.detection.ast_engine import _attribute_name
from agentshield.agentguard.security_pipeline.skill.detection.base import line_excerpt, raw_finding
from agentshield.agentguard.security_pipeline.skill.detection.models import (
    ReachabilityKind,
    ScanUnit,
    SkillScanPlan,
)

_MAX_INPUT_BYTES = 128 * 1024
_MAX_OUTPUT_BYTES = 256 * 1024
_MAX_DEPTH = 8
_MAX_TRANSFORMS = 12
_LABELS = (TaintLabel.UNTRUSTED_SKILL,)
_DECODERS = {
    "base64.b64decode": (base64.b64decode, "base64_decode"),
    "base64.urlsafe_b64decode": (base64.urlsafe_b64decode, "base64_urlsafe_decode"),
    "base64.b85decode": (base64.b85decode, "base85_decode"),
}
_SINKS = {
    "exec": ("CODE_EXEC", Severity.CRITICAL),
    "eval": ("CODE_EXEC", Severity.CRITICAL),
    "compile": ("CODE_EXEC", Severity.CRITICAL),
    "os.system": ("COMMAND_EXEC", Severity.CRITICAL),
    "subprocess.run": ("COMMAND_EXEC", Severity.HIGH),
    "subprocess.call": ("COMMAND_EXEC", Severity.HIGH),
    "subprocess.Popen": ("COMMAND_EXEC", Severity.HIGH),
}


@dataclass(frozen=True)
class _Transform:
    name: str
    line: int


@dataclass(frozen=True)
class _ConstantValue:
    value: str | bytes
    origin_line: int
    transforms: tuple[_Transform, ...] = ()

    def transformed(self, value: str | bytes, name: str, line: int) -> _ConstantValue:
        if len(self.transforms) >= _MAX_TRANSFORMS:
            raise ValueError("constant transform limit exceeded")
        return _ConstantValue(value, self.origin_line, (*self.transforms, _Transform(name, line)))


def _bounded(value: str | bytes) -> str | bytes:
    size = len(value.encode("utf-8")) if isinstance(value, str) else len(value)
    if size > _MAX_OUTPUT_BYTES:
        raise ValueError("decoded constant exceeds output limit")
    return value


def _reachability(unit: ScanUnit) -> tuple[PathReachability, ExecutionProof]:
    if unit.reachability in {ReachabilityKind.AUTO_TRIGGERED, ReachabilityKind.USER_INVOKED}:
        return PathReachability.REACHABLE, ExecutionProof.STATIC_REACHABLE
    if unit.reachability in {ReachabilityKind.NON_EXECUTABLE, ReachabilityKind.UNREACHABLE}:
        return PathReachability.UNREACHABLE, ExecutionProof.STATIC_UNREACHABLE
    return PathReachability.UNKNOWN, ExecutionProof.STATIC_UNKNOWN


class _ConstantEvaluator:
    def __init__(self, aliases: dict[str, str]) -> None:
        self.aliases = aliases

    def evaluate(
        self,
        node: ast.AST,
        environment: dict[str, _ConstantValue],
        *,
        depth: int = 0,
    ) -> _ConstantValue | None:
        if depth > _MAX_DEPTH:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            try:
                return _ConstantValue(_bounded(node.value), getattr(node, "lineno", 1))
            except ValueError:
                return None
        if isinstance(node, ast.Name):
            return environment.get(node.id)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self.evaluate(node.left, environment, depth=depth + 1)
            right = self.evaluate(node.right, environment, depth=depth + 1)
            if left is None or right is None or type(left.value) is not type(right.value):
                return None
            try:
                value = _bounded(left.value + right.value)  # type: ignore[operator]
            except ValueError:
                return None
            return _ConstantValue(
                value,
                min(left.origin_line, right.origin_line),
                (
                    *left.transforms,
                    *right.transforms,
                    _Transform("string_concat", getattr(node, "lineno", 1)),
                ),
            )
        if not isinstance(node, ast.Call):
            return None
        return self._call(node, environment, depth=depth)

    def _call(
        self,
        node: ast.Call,
        environment: dict[str, _ConstantValue],
        *,
        depth: int,
    ) -> _ConstantValue | None:
        name = _attribute_name(node.func, self.aliases)
        if name in _DECODERS and node.args:
            source = self.evaluate(node.args[0], environment, depth=depth + 1)
            if source is None:
                return None
            raw = source.value.encode("ascii") if isinstance(source.value, str) else source.value
            if len(raw) > _MAX_INPUT_BYTES:
                return None
            decoder, transform = _DECODERS[name]
            try:
                decoded = _bounded(decoder(raw))
            except (ValueError, TypeError, binascii.Error):
                return None
            return source.transformed(decoded, transform, getattr(node, "lineno", 1))
        if name == "bytes.fromhex" and node.args:
            source = self.evaluate(node.args[0], environment, depth=depth + 1)
            if source is None or not isinstance(source.value, str):
                return None
            try:
                decoded = _bounded(bytes.fromhex(source.value))
            except ValueError:
                return None
            return source.transformed(decoded, "hex_decode", getattr(node, "lineno", 1))
        if isinstance(node.func, ast.Attribute) and node.func.attr == "decode":
            source = self.evaluate(node.func.value, environment, depth=depth + 1)
            if source is None or not isinstance(source.value, bytes):
                return None
            encoding = "utf-8"
            if node.args:
                argument = self.evaluate(node.args[0], environment, depth=depth + 1)
                if argument is None or not isinstance(argument.value, str):
                    return None
                encoding = argument.value.casefold()
            if encoding not in {"ascii", "latin-1", "utf-8", "utf8"}:
                return None
            try:
                decoded_text = _bounded(source.value.decode(encoding))
            except (LookupError, UnicodeDecodeError):
                return None
            return source.transformed(decoded_text, "text_decode", getattr(node, "lineno", 1))
        return None


class _EmbeddedFlowVisitor(ast.NodeVisitor):
    def __init__(
        self,
        *,
        text: str,
        unit: ScanUnit,
        plan: SkillScanPlan,
        line_offset: int,
        unreachable_lines: frozenset[int],
    ) -> None:
        self.text = text
        self.unit = unit
        self.plan = plan
        self.line_offset = line_offset
        self.unreachable_lines = unreachable_lines
        self.aliases: dict[str, str] = {}
        self.environment: dict[str, _ConstantValue] = {}
        self.evaluator = _ConstantEvaluator(self.aliases)
        self.findings: list[RawAnalyzerFinding] = []

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            self.aliases[item.asname or item.name] = item.name

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for item in node.names:
            self.aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")

    def visit_Assign(self, node: ast.Assign) -> None:
        value = self.evaluator.evaluate(node.value, self.environment)
        if value is not None:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.environment[target.id] = value
        self._inspect_sink_calls(node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is None:
            return
        value = self.evaluator.evaluate(node.value, self.environment)
        if value is not None and isinstance(node.target, ast.Name):
            self.environment[node.target.id] = value
        self._inspect_sink_calls(node.value)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function(node)

    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        outer_environment = self.environment
        self.environment = dict(outer_environment)
        self.generic_visit(node)
        self.environment = outer_environment

    def visit_Call(self, node: ast.Call) -> None:
        self._emit_if_sink(node)
        self.generic_visit(node)

    def _inspect_sink_calls(self, node: ast.AST) -> None:
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                self._emit_if_sink(child)

    def _emit_if_sink(self, node: ast.Call) -> None:
        name = _attribute_name(node.func, self.aliases)
        sink = _SINKS.get(name)
        if sink is None or not node.args:
            return
        local_line = getattr(node, "lineno", 1)
        if local_line in self.unreachable_lines:
            return
        value = self.evaluator.evaluate(node.args[0], self.environment)
        if value is None or not value.transforms:
            return
        endpoint, severity = sink
        self.findings.append(self._finding(node, value, endpoint, severity))

    def _finding(
        self,
        node: ast.Call,
        value: _ConstantValue,
        sink: str,
        severity: Severity,
    ) -> RawAnalyzerFinding:
        sink_line = getattr(node, "lineno", 1) + self.line_offset
        source_line = value.origin_line + self.line_offset
        source_location = f"{self.unit.relative_path}:{source_line}"
        sink_location = f"{self.unit.relative_path}:{sink_line}"
        steps = [
            TaintStep(
                kind=TaintStepKind.PROPAGATION,
                location=source_location,
                input_labels=_LABELS,
                output_labels=_LABELS,
                input_state=TaintState.TAINTED,
                output_state=TaintState.TAINTED,
                confidence=0.98,
                rule_id="S-TAINT-PROP-EMBEDDED-001",
                evidence_refs=(source_location,),
            )
        ]
        steps.extend(
            TaintStep(
                kind=TaintStepKind.TRANSFORM,
                location=f"{self.unit.relative_path}:{item.line + self.line_offset}",
                input_labels=_LABELS,
                output_labels=_LABELS,
                input_state=TaintState.TAINTED,
                output_state=TaintState.TAINTED,
                confidence=0.98,
                rule_id=f"S-TAINT-TRANSFORM-{item.name.upper()}-001",
                evidence_refs=(f"{self.unit.relative_path}:{item.line + self.line_offset}",),
            )
            for item in value.transforms
        )
        reachability, proof = _reachability(self.unit)
        path = TaintPathContract(
            path_id=stable_id(
                "embedded_payload_path",
                self.plan.target_hash,
                source_location,
                sink_location,
                tuple(item.name for item in value.transforms),
            ),
            target_hash=self.plan.target_hash,
            source=TaintEndpoint(
                endpoint_type="EMBEDDED_UNTRUSTED_PAYLOAD",
                location=source_location,
                labels=_LABELS,
                confidence=0.98,
                rule_id="S-TAINT-SOURCE-EMBEDDED-001",
                evidence_refs=(source_location,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=tuple(steps),
            sink=TaintEndpoint(
                endpoint_type=sink,
                location=sink_location,
                labels=_LABELS,
                confidence=0.98,
                rule_id=f"S-TAINT-SINK-{sink}-001",
                evidence_refs=(sink_location,),
            ),
            impact=f"embedded Skill payload reaches {sink}",
            state=TaintState.TAINTED,
            confidence=0.98,
            analysis_complete=True,
            label_states=(
                TaintLabelState(
                    label=TaintLabel.UNTRUSTED_SKILL,
                    state=TaintState.TAINTED,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=0.98,
                    propagation_confidence=0.98,
                ),
            ),
            analysis_scope=("bounded_constant_decoding", "static_taint"),
            supported_scope=("literal_constants", "bounded_decoders", "intra_file"),
            reachability=reachability,
            execution_proof=proof,
        )
        finding = raw_finding(
            plan=self.plan,
            unit=self.unit,
            engine=AnalyzerEngine.TAINT,
            engine_version="m03-taint-1.3.0",
            rule_id="S-TAINT-EMBEDDED-CODE-001",
            severity=severity,
            confidence=0.98,
            line=sink_line,
            excerpt=line_excerpt(self.text, getattr(node, "lineno", 1)),
            root_cause="embedded_payload_execution",
            impact=path.impact,
            category="S03",
            signals=(
                "bounded_constant_decode",
                *(f"transform:{item.name}" for item in value.transforms),
                f"sink:{sink}",
            ),
            labels=_LABELS,
            completeness=AnalysisCompleteness.COMPLETE,
            taint_path=path,
            mitigations=("remove dynamic execution or replace it with a fixed implementation",),
        )
        payload = dict(finding.raw_payload)
        payload.update(
            {
                "decoded_content_hash": hashlib.sha256(
                    value.value.encode("utf-8") if isinstance(value.value, str) else value.value
                ).hexdigest(),
                "decoded_content_type": "text" if isinstance(value.value, str) else "bytes",
                "decoder_bounded": True,
                "decoder_executed_target_code": False,
            }
        )
        return finding.model_copy(update={"raw_payload": payload})


def embedded_constant_findings(
    *,
    tree: ast.AST,
    text: str,
    unit: ScanUnit,
    plan: SkillScanPlan,
    line_offset: int,
    unreachable_lines: frozenset[int],
) -> tuple[RawAnalyzerFinding, ...]:
    visitor = _EmbeddedFlowVisitor(
        text=text,
        unit=unit,
        plan=plan,
        line_offset=line_offset,
        unreachable_lines=unreachable_lines,
    )
    visitor.visit(tree)
    unique = {
        (item.rule_id, item.raw_location.line, item.raw_payload.get("sink")): item
        for item in visitor.findings
    }
    return tuple(unique[key] for key in sorted(unique, key=str))
