"""Deterministic, bounded, intra-function multi-label taint analysis."""

from __future__ import annotations

import ast
from dataclasses import dataclass, replace
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity, SourceTrust, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.plans_v2.common.contracts import (
    TaintEndpoint,
    TaintLabelState,
    TaintPathContract,
    TaintStep,
    aggregate_label_state,
)
from agentshield.agentguard.plans_v2.common.enums import (
    ExecutionProof,
    PathReachability,
    ProofStatus,
    TaintState,
    TaintStepKind,
)
from agentshield.agentguard.plans_v2.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.plans_v2.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.plans_v2.skill.detection.ast_engine import (
    _SENSITIVE_ENVIRONMENT_NAME,
    _attribute_name,
    _constant_string,
    _keyword_bool,
)
from agentshield.agentguard.plans_v2.skill.detection.base import line_excerpt, python_sources, raw_finding
from agentshield.agentguard.plans_v2.skill.detection.constant_flow import embedded_constant_findings
from agentshield.agentguard.plans_v2.skill.detection.control_flow import PythonControlFlowProvider
from agentshield.agentguard.plans_v2.skill.detection.function_summaries import (
    FunctionSummary,
    SummaryFlow,
    summarize_functions,
)
from agentshield.agentguard.plans_v2.skill.detection.models import ScanUnit, SkillScanPlan

SOURCE_RULES: dict[str, tuple[str, tuple[TaintLabel, ...]]] = {
    "input": ("USER_CONTROLLED", (TaintLabel.USER_CONTROLLED,)),
    "os.getenv": ("SECRET", (TaintLabel.SECRET, TaintLabel.CONTEXT)),
    "os.environ.get": ("SECRET", (TaintLabel.SECRET, TaintLabel.CONTEXT)),
    "requests.get": ("NETWORK_CONTROLLED", (TaintLabel.NETWORK_CONTROLLED,)),
    "httpx.get": ("NETWORK_CONTROLLED", (TaintLabel.NETWORK_CONTROLLED,)),
    "tool_output": ("TOOL_OUTPUT", (TaintLabel.TOOL_OUTPUT,)),
    "get_tool_output": ("TOOL_OUTPUT", (TaintLabel.TOOL_OUTPUT,)),
    "tenant_data": ("TENANT_DATA", (TaintLabel.TENANT_DATA,)),
    "get_tenant_data": ("TENANT_DATA", (TaintLabel.TENANT_DATA,)),
    "skill_instruction": ("UNTRUSTED_SKILL", (TaintLabel.UNTRUSTED_SKILL,)),
    "get_skill_instruction": ("UNTRUSTED_SKILL", (TaintLabel.UNTRUSTED_SKILL,)),
    "tool_description": ("UNTRUSTED_TOOL_DESC", (TaintLabel.UNTRUSTED_TOOL_DESC,)),
    "get_context": ("CONTEXT", (TaintLabel.CONTEXT,)),
    "read_file": ("FILE_CONTENT", (TaintLabel.FILE_CONTENT,)),
    "llm.generate": ("LLM_OUTPUT", (TaintLabel.LLM_OUTPUT,)),
    "model.generate": ("LLM_OUTPUT", (TaintLabel.LLM_OUTPUT,)),
}
TRANSFORMS = {
    "base64.b64encode": "base64",
    "base64.b64decode": "base64",
    "urllib.parse.quote": "url_encoding",
    "urllib.parse.unquote": "url_encoding",
    "json.dumps": "json_serialization",
    "json.loads": "json_serialization",
    "html.escape": "string_escaping",
    "render_template": "template_rendering",
}
RECEIVER_TRANSFORMS = {
    "encode": "string_encode",
    "decode": "string_decode",
    "hex": "hex_encoding",
}
SINK_RULES: dict[str, tuple[str, str, str, Severity]] = {
    "eval": ("CODE_EXEC", "S03", "tainted_code_execution", Severity.CRITICAL),
    "exec": ("CODE_EXEC", "S03", "tainted_code_execution", Severity.CRITICAL),
    "os.system": ("COMMAND_EXEC", "S03", "tainted_command_execution", Severity.CRITICAL),
    "subprocess.run": ("COMMAND_EXEC", "S03", "tainted_command_execution", Severity.HIGH),
    "subprocess.Popen": ("COMMAND_EXEC", "S03", "tainted_command_execution", Severity.HIGH),
    "subprocess.call": ("COMMAND_EXEC", "S03", "tainted_command_execution", Severity.HIGH),
    "requests.post": ("NETWORK_OUT", "S02", "sensitive_network_exfiltration", Severity.HIGH),
    "httpx.post": ("NETWORK_OUT", "S02", "sensitive_network_exfiltration", Severity.HIGH),
    "print": ("LOG_OUTPUT", "S02", "sensitive_output_disclosure", Severity.HIGH),
    "write_file": ("FILE_WRITE", "S04", "tainted_file_write", Severity.HIGH),
    "write_persistent": ("PERSISTENCE", "S05", "tainted_persistence", Severity.HIGH),
    "add_to_context": ("LLM_CONTEXT", "S07", "tool_output_prompt_injection", Severity.HIGH),
    "deploy": ("HIGH_IMPACT_TOOL", "S07", "llm_high_impact_action", Severity.HIGH),
    "delete": ("HIGH_IMPACT_TOOL", "S07", "llm_high_impact_action", Severity.HIGH),
    "pay": ("HIGH_IMPACT_TOOL", "S07", "llm_high_impact_action", Severity.HIGH),
    "rotate_credentials": (
        "HIGH_IMPACT_TOOL",
        "S07",
        "llm_high_impact_action",
        Severity.HIGH,
    ),
}


@dataclass(frozen=True)
class TreatmentRule:
    rule_id: str
    kind: TaintStepKind
    applicable_labels: frozenset[TaintLabel]
    applicable_sinks: frozenset[str]
    preconditions: tuple[str, ...]
    output_state: TaintState


TREATMENT_RULES: tuple[TreatmentRule, ...] = (
    TreatmentRule(
        "S-TAINT-GUARD-CMD-001",
        TaintStepKind.GUARD,
        frozenset({TaintLabel.USER_CONTROLLED, TaintLabel.COMMAND}),
        frozenset({"COMMAND_EXEC"}),
        ("command selected from a fixed mapping", "argv array", "shell=False"),
        TaintState.VALIDATED,
    ),
    TreatmentRule(
        "S-TAINT-SANITIZE-SQL-001",
        TaintStepKind.SANITIZER,
        frozenset({TaintLabel.USER_CONTROLLED, TaintLabel.NETWORK_CONTROLLED}),
        frozenset({"SQL_QUERY"}),
        ("parameter placeholders used", "parameters bound separately by the driver"),
        TaintState.SANITIZED,
    ),
    TreatmentRule(
        "S-TAINT-GUARD-PATH-001",
        TaintStepKind.VALIDATOR,
        frozenset({TaintLabel.PATH, TaintLabel.USER_CONTROLLED}),
        frozenset({"FILE_WRITE", "PERSISTENCE"}),
        ("realpath evaluated", "resolved path inside allowed root"),
        TaintState.VALIDATED,
    ),
    TreatmentRule(
        "S-TAINT-GUARD-NET-001",
        TaintStepKind.VALIDATOR,
        frozenset({TaintLabel.NETWORK_CONTROLLED}),
        frozenset({"NETWORK_OUT"}),
        ("scheme, host, and IP allowlisted", "every redirect hop revalidated"),
        TaintState.VALIDATED,
    ),
    TreatmentRule(
        "S-TAINT-DECLASSIFY-001",
        TaintStepKind.DECLASSIFIER,
        frozenset({TaintLabel.SECRET, TaintLabel.TENANT_DATA}),
        frozenset({"NETWORK_OUT", "LLM_CONTEXT"}),
        ("all sensitive fields covered", "masking result proven"),
        TaintState.DECLASSIFIED,
    ),
)


def treatment_step(
    *,
    rule: TreatmentRule,
    labels: tuple[TaintLabel, ...],
    sink: str,
    location: str,
    proven: bool,
) -> TaintStep:
    """Create a sink-specific treatment; unrelated labels are never removed."""

    applicable = sink in rule.applicable_sinks and bool(set(labels) & rule.applicable_labels)
    proof = ProofStatus.PROVEN if proven and applicable else ProofStatus.UNPROVEN
    input_label_states = tuple(
        TaintLabelState(
            label=label,
            state=TaintState.TAINTED,
            source_trust=SourceTrust.UNTRUSTED,
            source_confidence=0.9,
            propagation_confidence=0.9,
        )
        for label in labels
    )
    output_label_states = tuple(
        item.model_copy(
            update={
                "state": (
                    rule.output_state
                    if proof is ProofStatus.PROVEN and item.label in rule.applicable_labels
                    else TaintState.TAINTED
                    if proof is ProofStatus.PROVEN
                    else TaintState.UNKNOWN
                )
            }
        )
        for item in input_label_states
    )
    output = aggregate_label_state(output_label_states)
    return TaintStep(
        kind=rule.kind,
        location=location,
        input_labels=labels,
        output_labels=labels,
        input_state=TaintState.TAINTED,
        output_state=output,
        confidence=0.95 if proof is ProofStatus.PROVEN else 0.5,
        rule_id=rule.rule_id,
        evidence_refs=(location,),
        applicable_sinks=tuple(sorted(rule.applicable_sinks)),
        preconditions=rule.preconditions,
        proof_status=proof,
        input_label_states=input_label_states,
        output_label_states=output_label_states,
    )


@dataclass(frozen=True)
class _Trace:
    labels: tuple[TaintLabel, ...]
    source_type: str
    source_location: str
    source_rule: str
    steps: tuple[TaintStep, ...] = ()
    state: TaintState = TaintState.TAINTED
    confidence: float = 0.9
    incomplete_reason: str | None = None


def _merge(traces: list[_Trace], location: str, rule_id: str) -> _Trace | None:
    if not traces:
        return None
    primary = traces[0]
    labels = tuple(dict.fromkeys(label for trace in traces for label in trace.labels))
    state = (
        TaintState.UNKNOWN
        if any(trace.state is TaintState.UNKNOWN for trace in traces)
        else primary.state
    )
    step = TaintStep(
        kind=TaintStepKind.PROPAGATION,
        location=location,
        input_labels=labels,
        output_labels=labels,
        input_state=state,
        output_state=state,
        confidence=min(trace.confidence for trace in traces),
        rule_id=rule_id,
        evidence_refs=(location,),
    )
    reason = next((trace.incomplete_reason for trace in traces if trace.incomplete_reason), None)
    return replace(
        primary, labels=labels, state=state, steps=primary.steps + (step,), incomplete_reason=reason
    )


class _FunctionAnalyzer:
    def __init__(
        self,
        *,
        text: str,
        unit: ScanUnit,
        plan: SkillScanPlan,
        aliases: dict[str, str],
        node_budget: int,
        fixed_maps: set[str] | None = None,
        line_offset: int = 0,
        unreachable_lines: frozenset[int] = frozenset(),
        function_summaries: dict[str, FunctionSummary] | None = None,
    ) -> None:
        self.text = text
        self.unit = unit
        self.plan = plan
        self.aliases = aliases
        self.node_budget = node_budget
        self.nodes_seen = 0
        self.env: dict[str, _Trace | None] = {}
        self.fixed_maps = set(fixed_maps or ())
        self.line_offset = line_offset
        self.budget_exceeded = False
        self.findings: list[RawAnalyzerFinding] = []
        self.unreachable_lines = unreachable_lines
        self.function_summaries = function_summaries or {}

    def analyze(self, statements: list[ast.stmt]) -> None:
        for statement in statements:
            if getattr(statement, "lineno", 0) in self.unreachable_lines:
                continue
            self.nodes_seen += 1
            if self.nodes_seen > self.node_budget and not self.budget_exceeded:
                self.budget_exceeded = True
                for name, trace in tuple(self.env.items()):
                    if trace is not None:
                        self.env[name] = self._unknown(trace, statement, "node budget exceeded")
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value = statement.value
                targets = (
                    statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                )
                if isinstance(value, ast.Dict) and all(
                    _constant_string(item) is not None
                    for item in (*value.keys, *value.values)
                    if item is not None
                ):
                    for target in targets:
                        if isinstance(target, ast.Name):
                            self.fixed_maps.add(target.id)
                trace = self.expression(value)
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.env[target.id] = trace
            elif isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Call):
                self.call(statement.value)
            elif isinstance(statement, ast.Return) and statement.value is not None:
                self.expression(statement.value)
                break
            elif isinstance(statement, ast.Raise):
                if statement.exc is not None:
                    self.expression(statement.exc)
                break
            elif isinstance(statement, ast.If):
                self.expression(statement.test)
                if_branches = (
                    self._analyze_branch(statement.body),
                    self._analyze_branch(statement.orelse),
                )
                self._merge_branch_state(if_branches, statement)
            elif isinstance(statement, (ast.For, ast.AsyncFor, ast.While)):
                if isinstance(statement, ast.While):
                    self.expression(statement.test)
                else:
                    self.expression(statement.iter)
                loop_branches = (
                    self._analyze_branch(statement.body),
                    self._analyze_branch(statement.orelse),
                    self._analyze_branch([]),
                )
                self._merge_branch_state(loop_branches, statement)
            elif isinstance(statement, ast.Try):
                try_branches = [self._analyze_branch(statement.body)]
                try_branches.extend(self._analyze_branch(item.body) for item in statement.handlers)
                try_branches.append(self._analyze_branch(statement.orelse))
                self._merge_branch_state(tuple(try_branches), statement)
                if statement.finalbody:
                    self.analyze(statement.finalbody)
            elif isinstance(statement, (ast.With, ast.AsyncWith)):
                self.analyze(statement.body)

    def _analyze_branch(self, statements: list[ast.stmt]) -> _FunctionAnalyzer:
        branch = _FunctionAnalyzer(
            text=self.text,
            unit=self.unit,
            plan=self.plan,
            aliases=self.aliases,
            node_budget=max(1, self.node_budget - self.nodes_seen),
            fixed_maps=self.fixed_maps,
            line_offset=self.line_offset,
            unreachable_lines=self.unreachable_lines,
            function_summaries=self.function_summaries,
        )
        branch.env = dict(self.env)
        branch.analyze(statements)
        self.findings.extend(branch.findings)
        self.budget_exceeded = self.budget_exceeded or branch.budget_exceeded
        return branch

    def _merge_branch_state(
        self,
        branches: tuple[_FunctionAnalyzer, ...],
        node: ast.AST,
    ) -> None:
        names = {name for branch in branches for name in branch.env}
        merged: dict[str, _Trace | None] = {}
        for name in names:
            traces = [branch.env.get(name) for branch in branches]
            present = [trace for trace in traces if trace is not None]
            merged[name] = _merge(
                present,
                self._location(node),
                "S-TAINT-PROP-CFG-MERGE-001",
            )
        self.env = merged

    def expression(self, node: ast.AST | None) -> _Trace | None:
        if node is None:
            return None
        location = self._location(node)
        if isinstance(node, ast.Name):
            trace = self.env.get(node.id)
            if trace is None:
                return None
            return _merge([trace], location, "S-TAINT-PROP-NAME-001")
        if isinstance(node, ast.Subscript):
            if (
                isinstance(node.value, ast.Attribute)
                and _attribute_name(node.value, self.aliases) == "os.environ"
            ):
                environment_name = _constant_string(node.slice)
                if environment_name is None or _SENSITIVE_ENVIRONMENT_NAME.search(environment_name):
                    return self._source(
                        node,
                        "SECRET",
                        (TaintLabel.SECRET, TaintLabel.CONTEXT),
                        "S-TAINT-SOURCE-SECRET-001",
                    )
                return None
            base = self.expression(node.value)
            index = self.expression(node.slice)
            return _merge(
                [trace for trace in (base, index) if trace],
                location,
                "S-TAINT-PROP-INDEX-001",
            )
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return _merge(
                [trace for item in node.elts if (trace := self.expression(item))],
                location,
                "S-TAINT-PROP-CONTAINER-001",
            )
        if isinstance(node, ast.Dict):
            items = [*node.keys, *node.values]
            return _merge(
                [trace for item in items if item and (trace := self.expression(item))],
                location,
                "S-TAINT-PROP-CONTAINER-001",
            )
        if isinstance(node, ast.JoinedStr):
            traces = [
                trace
                for value in node.values
                if isinstance(value, ast.FormattedValue) and (trace := self.expression(value.value))
            ]
            merged = _merge(traces, location, "S-TAINT-PROP-FSTRING-001")
            return self._transform(merged, location, "formatting")
        if isinstance(node, ast.BinOp):
            traces = [trace for item in (node.left, node.right) if (trace := self.expression(item))]
            return _merge(traces, location, "S-TAINT-PROP-BINOP-001")
        if isinstance(node, ast.Attribute):
            return self.expression(node.value)
        if isinstance(node, ast.Call):
            return self.call(node)
        return None

    def call(self, node: ast.Call) -> _Trace | None:
        name = _attribute_name(node.func, self.aliases)
        location = self._location(node)
        if name in SOURCE_RULES:
            if name in {"os.getenv", "os.environ.get"} and node.args:
                environment_name = _constant_string(node.args[0])
                if environment_name is not None and not _SENSITIVE_ENVIRONMENT_NAME.search(
                    environment_name
                ):
                    return None
            source_type, labels = SOURCE_RULES[name]
            return self._source(node, source_type, labels, f"S-TAINT-SOURCE-{source_type}-001")
        if name.endswith(".read") and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Call):
                base_name = _attribute_name(node.func.value.func, self.aliases)
                if base_name in {"open", "pathlib.Path.open"}:
                    return self._source(
                        node,
                        "FILE_CONTENT",
                        (TaintLabel.FILE_CONTENT,),
                        "S-TAINT-SOURCE-FILE-001",
                    )
        argument_traces = [
            trace
            for argument in (*node.args, *(item.value for item in node.keywords))
            if (trace := self.expression(argument))
        ]
        receiver_trace = (
            self.expression(node.func.value) if isinstance(node.func, ast.Attribute) else None
        )
        traces = [*([receiver_trace] if receiver_trace is not None else []), *argument_traces]
        summary = self.function_summaries.get(name)
        if summary is not None:
            merged_summary = _merge(traces, location, "S-TAINT-SUMMARY-CALL-001")
            if not summary.analysis_complete:
                return (
                    self._unknown(
                        merged_summary,
                        node,
                        summary.truncation_reason or "function summary incomplete",
                    )
                    if merged_summary is not None
                    else None
                )
            if SummaryFlow.PARAMETER_TO_SINK in summary.flows:
                if merged_summary is not None:
                    for sink_name in summary.sink_names:
                        self._emit_sink(node, sink_name, merged_summary)
            if SummaryFlow.SOURCE_TO_RETURN in summary.flows and summary.source_names:
                source_name = summary.source_names[0]
                source_type, labels = SOURCE_RULES[source_name]
                return self._source(
                    node,
                    source_type,
                    labels,
                    f"S-TAINT-SOURCE-{source_type}-SUMMARY-001",
                )
            if SummaryFlow.PARAMETER_TO_RETURN in summary.flows:
                return merged_summary
            if merged_summary is not None:
                return self._unknown(merged_summary, node, "summary has no registered return flow")
            return None
        if name in SINK_RULES:
            sink_traces = traces
            if name in {"requests.post", "httpx.post"} and node.args:
                payload_nodes = [*node.args[1:], *(item.value for item in node.keywords)]
                sink_traces = [trace for item in payload_nodes if (trace := self.expression(item))]
            for trace in sink_traces:
                self._emit_sink(node, name, trace)
            return _merge(traces, location, "S-TAINT-PROP-SINK-RETURN-001")
        merged = _merge(traces, location, "S-TAINT-PROP-CALL-001")
        if name in TRANSFORMS:
            return self._transform(merged, location, TRANSFORMS[name])
        method_name = name.rpartition(".")[2]
        if receiver_trace is not None and method_name in RECEIVER_TRANSFORMS:
            return self._transform(merged, location, RECEIVER_TRANSFORMS[method_name])
        if merged is not None:
            return self._unknown(merged, node, f"unsupported call: {name or '<dynamic>'}")
        return None

    def _source(
        self,
        node: ast.AST,
        source_type: str,
        labels: tuple[TaintLabel, ...],
        rule_id: str,
    ) -> _Trace:
        return _Trace(
            labels=labels,
            source_type=source_type,
            source_location=self._location(node),
            source_rule=rule_id,
        )

    def _transform(self, trace: _Trace | None, location: str, transform: str) -> _Trace | None:
        if trace is None:
            return None
        step = TaintStep(
            kind=TaintStepKind.TRANSFORM,
            location=location,
            input_labels=trace.labels,
            output_labels=trace.labels,
            input_state=trace.state,
            output_state=trace.state,
            confidence=trace.confidence,
            rule_id=f"S-TAINT-TRANSFORM-{transform.upper()}-001",
            evidence_refs=(location,),
        )
        return replace(trace, steps=trace.steps + (step,))

    def _unknown(self, trace: _Trace, node: ast.AST, reason: str) -> _Trace:
        location = self._location(node)
        step = TaintStep(
            kind=TaintStepKind.PROPAGATION,
            location=location,
            input_labels=trace.labels,
            output_labels=trace.labels,
            input_state=trace.state,
            output_state=TaintState.UNKNOWN,
            confidence=trace.confidence * 0.7,
            rule_id="S-TAINT-UNKNOWN-001",
            evidence_refs=(location,),
        )
        return replace(
            trace,
            steps=trace.steps + (step,),
            state=TaintState.UNKNOWN,
            confidence=trace.confidence * 0.7,
            incomplete_reason=reason,
        )

    def _emit_sink(self, node: ast.Call, name: str, trace: _Trace) -> None:
        sink, category, root_cause, severity = SINK_RULES[name]
        location = self._location(node)
        if self._proven_fixed_command(node, sink, trace):
            return
        path = TaintPathContract(
            path_id=stable_id(
                "taint_path",
                self.plan.target_hash,
                trace.source_location,
                location,
                trace.labels,
            ),
            target_hash=self.plan.target_hash,
            source=TaintEndpoint(
                endpoint_type=trace.source_type,
                location=trace.source_location,
                labels=trace.labels,
                confidence=trace.confidence,
                rule_id=trace.source_rule,
                evidence_refs=(trace.source_location,),
            ),
            source_trust=SourceTrust.UNTRUSTED,
            steps=trace.steps,
            sink=TaintEndpoint(
                endpoint_type=sink,
                location=location,
                labels=trace.labels,
                confidence=trace.confidence,
                rule_id=f"S-TAINT-SINK-{sink}-001",
                evidence_refs=(location,),
            ),
            impact=f"{trace.source_type} reaches {sink}",
            state=trace.state,
            confidence=trace.confidence,
            analysis_complete=trace.incomplete_reason is None,
            truncation_reason=trace.incomplete_reason,
            label_states=tuple(
                TaintLabelState(
                    label=label,
                    state=trace.state,
                    source_trust=SourceTrust.UNTRUSTED,
                    source_confidence=trace.confidence,
                    propagation_confidence=trace.confidence,
                )
                for label in trace.labels
            ),
            reachability=PathReachability.REACHABLE,
            execution_proof=ExecutionProof.STATIC_REACHABLE,
        )
        self.findings.append(
            raw_finding(
                plan=self.plan,
                unit=self.unit,
                engine=AnalyzerEngine.TAINT,
                engine_version="m03-taint-1.2.0",
                rule_id=f"S-TAINT-{category}-{sink}-001",
                severity=severity,
                confidence=trace.confidence,
                line=getattr(node, "lineno", 1) + self.line_offset,
                excerpt=line_excerpt(self.text, getattr(node, "lineno", 1)),
                root_cause=root_cause,
                impact=path.impact,
                category=category,
                signals=(trace.source_type, sink, trace.state.value),
                labels=trace.labels,
                completeness=(
                    AnalysisCompleteness.COMPLETE
                    if path.analysis_complete
                    else AnalysisCompleteness.PARTIAL
                ),
                truncation_reason=path.truncation_reason,
                taint_path=path,
            )
        )

    def _proven_fixed_command(self, node: ast.Call, sink: str, trace: _Trace) -> bool:
        if sink != "COMMAND_EXEC" or not node.args or _keyword_bool(node, "shell") is not False:
            return False
        command = node.args[0]
        if not isinstance(command, (ast.List, ast.Tuple)) or not command.elts:
            return False
        executable = command.elts[0]
        fixed = _constant_string(executable) is not None or (
            isinstance(executable, ast.Subscript)
            and isinstance(executable.value, ast.Name)
            and executable.value.id in self.fixed_maps
        )
        if not fixed:
            return False
        treatment_step(
            rule=TREATMENT_RULES[0],
            labels=trace.labels,
            sink=sink,
            location=self._location(node),
            proven=True,
        )
        return True

    def _location(self, node: ast.AST) -> str:
        line = getattr(node, "lineno", 1) + self.line_offset
        return f"{self.unit.relative_path}:{line}"


class SkillTaintAnalyzer:
    engine = AnalyzerEngine.TAINT
    engine_version = "m03-taint-1.2.0"

    def __init__(self, *, node_budget: int = 10_000) -> None:
        if node_budget < 1:
            raise ValueError("node_budget must be positive")
        self.node_budget = node_budget

    def analyze(self, root: Path, plan: SkillScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        cross_file_summaries = self._cross_file_summaries(root, plan)
        for unit in plan.units:
            for text, line_offset in python_sources(root, unit):
                try:
                    tree = ast.parse(text, filename=unit.relative_path)
                except SyntaxError:
                    continue
                aliases = self._aliases(tree)
                fixed_maps = self._fixed_maps(tree)
                local_summaries = {
                    item.function_name: item
                    for item in summarize_functions(
                        text,
                        target_hash=plan.target_hash,
                        rule_version="skill-rules-1.2.0",
                        source_names=frozenset(SOURCE_RULES),
                        sink_names=frozenset(SINK_RULES),
                        node_budget=self.node_budget,
                    )
                }
                function_summaries = {**cross_file_summaries, **local_summaries}
                cfg = PythonControlFlowProvider()
                unreachable_lines = cfg.unreachable_lines(
                    text, unit_id=f"{unit.relative_path}:{line_offset}"
                )
                findings.extend(
                    embedded_constant_findings(
                        tree=tree,
                        text=text,
                        unit=unit,
                        plan=plan,
                        line_offset=line_offset,
                        unreachable_lines=unreachable_lines,
                    )
                )
                module = _FunctionAnalyzer(
                    text=text,
                    unit=unit,
                    plan=plan,
                    aliases=aliases,
                    node_budget=self.node_budget,
                    fixed_maps=fixed_maps,
                    line_offset=line_offset,
                    unreachable_lines=unreachable_lines,
                    function_summaries=function_summaries,
                )
                module.analyze(tree.body)
                findings.extend(module.findings)
                for node in ast.walk(tree):
                    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    analyzer = _FunctionAnalyzer(
                        text=text,
                        unit=unit,
                        plan=plan,
                        aliases=aliases,
                        node_budget=self.node_budget,
                        fixed_maps=fixed_maps,
                        line_offset=line_offset,
                        unreachable_lines=unreachable_lines,
                        function_summaries=function_summaries,
                    )
                    analyzer.analyze(node.body)
                    findings.extend(analyzer.findings)
        return tuple(findings)

    def _cross_file_summaries(
        self,
        root: Path,
        plan: SkillScanPlan,
    ) -> dict[str, FunctionSummary]:
        """Index uniquely resolvable Python function summaries across local modules."""

        candidates: dict[str, list[FunctionSummary]] = {}
        for unit in plan.units:
            if unit.language != "python":
                continue
            sources = python_sources(root, unit)
            if len(sources) != 1:
                continue
            text, _ = sources[0]
            try:
                summaries = summarize_functions(
                    text,
                    target_hash=plan.target_hash,
                    rule_version="skill-rules-1.2.0",
                    source_names=frozenset(SOURCE_RULES),
                    sink_names=frozenset(SINK_RULES),
                    node_budget=self.node_budget,
                )
            except SyntaxError:
                continue
            parts = list(Path(unit.relative_path).with_suffix("").parts)
            if parts and parts[-1] == "__init__":
                parts.pop()
            module_names = {".".join(parts[index:]) for index in range(len(parts)) if parts[index:]}
            for summary in summaries:
                for module_name in module_names:
                    candidates.setdefault(f"{module_name}.{summary.function_name}", []).append(
                        summary
                    )
        return {
            name: summaries[0]
            for name, summaries in candidates.items()
            if len({item.function_hash for item in summaries}) == 1
        }

    @staticmethod
    def _aliases(tree: ast.AST) -> dict[str, str]:
        aliases: dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    aliases[item.asname or item.name] = item.name
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                for item in node.names:
                    aliases[item.asname or item.name] = f"{module}.{item.name}".strip(".")
        return aliases

    @staticmethod
    def _fixed_maps(tree: ast.AST) -> set[str]:
        fixed: set[str] = set()
        for node in getattr(tree, "body", ()):
            if not isinstance(node, ast.Assign) or not isinstance(node.value, ast.Dict):
                continue
            if not all(
                _constant_string(item) is not None
                for item in (*node.value.keys, *node.value.values)
                if item is not None
            ):
                continue
            fixed.update(target.id for target in node.targets if isinstance(target, ast.Name))
        return fixed
