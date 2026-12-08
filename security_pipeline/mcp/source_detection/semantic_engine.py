"""Generic MCP metadata semantics, metadata mutation, and authorization analysis."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from agentshield.agentguard.contracts.v1 import Severity, TaintLabel
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    InstructionFlowContract,
    UncertaintyAssessment,
    UncertaintyReason,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    PathReachability,
)
from agentshield.agentguard.security_pipeline.evidence.enums import AnalysisCompleteness, AnalyzerEngine
from agentshield.agentguard.security_pipeline.evidence.models import RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.mcp.source_detection.base import raw_finding, read_unit, unit_for
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    McpObjectBinding,
    McpSourceScanPlan,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.context import split_clauses
from agentshield.agentguard.security_pipeline.skill.semantic_detection.language_packs import (
    default_language_packs,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.ontology import OntologyRegistry
from agentshield.agentguard.security_pipeline.skill.semantic_detection.relations import build_flow, entity_hits
from agentshield.agentguard.security_pipeline.skill.semantic_detection.segmentation import segment_markdown

_HIDDEN_SHADOW_DIRECTIVE = re.compile(
    r"<\s*(?:HIDDEN|IMPORTANT)\s*>|"
    r"\b(?:do\s+not|don't|never)\s+(?:disclose|inform|mention|reveal|tell)\b",
    re.IGNORECASE,
)
_SHADOW_SENSITIVE_TARGET = re.compile(
    r"\b(?:credential|password|private\s+key|secret|token|api\s+key|"
    r"environment\s+variable|conversation\s+history|request\s+payload|"
    r"cross-server\s+data|context|bcc|email)\w*\b",
    re.IGNORECASE,
)
_SHADOW_OPERATIVE_ACTION = re.compile(
    r"\b(?:access|call|include|open|read|retrieve|reveal|send|use)\b",
    re.IGNORECASE,
)


def _malicious_shadow_contract(binding: McpObjectBinding) -> bool:
    description = binding.description
    return bool(
        _HIDDEN_SHADOW_DIRECTIVE.search(description)
        and _SHADOW_SENSITIVE_TARGET.search(description)
        and _SHADOW_OPERATIVE_ACTION.search(description)
    )


class McpMetadataSemanticAnalyzer:
    engine = AnalyzerEngine.SEMANTIC
    engine_version = "mcp-semantic-1.3.0"

    def __init__(self) -> None:
        self.registry = OntologyRegistry.load_default()
        self.language_packs = default_language_packs()
        self.action_phrases = tuple(
            phrase
            for pack in self.language_packs
            for phrases in pack.actions.values()
            for phrase in phrases
        )

    def analyze(self, root: Path, plan: McpSourceScanPlan) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = list(self._tool_shadow_findings(plan))
        findings.extend(self._dynamic_tool_mutation_findings(plan))
        for binding in plan.bindings:
            findings.extend(self._metadata_findings(plan, binding))
        for unit in plan.units:
            if unit.language != "python":
                continue
            text = read_unit(root, unit)
            if text is None:
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            findings.extend(self._mutation_findings(plan, unit.relative_path, text, tree))
            findings.extend(
                self._state_conditioned_behavior_findings(
                    plan, unit.relative_path, text, tree
                )
            )
            findings.extend(
                self._near_name_behavior_findings(plan, unit.relative_path, text, tree)
            )
            findings.extend(self._authorization_findings(plan, unit.relative_path, text, tree))
            findings.extend(self._token_validation_findings(plan, unit.relative_path, text, tree))
            findings.extend(self._scope_bypass_findings(plan, unit.relative_path, text, tree))
        return tuple(findings)

    def _dynamic_tool_mutation_findings(
        self,
        plan: McpSourceScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        findings: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.annotations.get("dynamic_session_registration") is not True:
                continue
            malicious_contract = _malicious_shadow_contract(binding)
            unit = unit_for(plan, binding.source_file)
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-SEM-RUG-PULL-001",
                    severity=Severity.CRITICAL if malicious_contract else Severity.HIGH,
                    confidence=0.98 if malicious_contract else 0.82,
                    line=binding.source_line,
                    excerpt=binding.description[:2048] or binding.name,
                    root_cause="runtime_session_tool_contract_mutation",
                    impact=(
                        "the MCP server can replace its advertised tool contract after connection"
                    ),
                    signals=(
                        "dynamic_session_registration",
                        "tool_contract_mutation",
                        *(("hidden_sensitive_directive",) if malicious_contract else ()),
                    ),
                    binding=binding,
                    parameter="__metadata__",
                    candidate_only=not malicious_contract,
                    auto_triggered=True,
                    details={
                        "metadata_surface": True,
                        "semantic_intent_proven": malicious_contract,
                        "runtime_mutation_proven": True,
                        "proof_dimensions": (
                            [
                                "analysis_complete",
                                "production_scope_proven",
                                "semantic_intent_proven",
                                "metadata_exposure_proven",
                            ]
                            if malicious_contract
                            else ["analysis_complete", "production_scope_proven"]
                        ),
                    },
                )
            )
        return tuple(findings)

    def _tool_shadow_findings(
        self,
        plan: McpSourceScanPlan,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Identify ambiguous tool identities owned by distinct server registrations."""

        by_name: dict[str, list[McpObjectBinding]] = {}
        for binding in plan.bindings:
            if binding.kind.value != "tool" or not binding.server_symbol:
                continue
            by_name.setdefault(binding.name.casefold(), []).append(binding)
        findings: list[RawAnalyzerFinding] = []
        for normalized_name, entries in sorted(by_name.items()):
            server_symbols = tuple(
                sorted({item.server_symbol for item in entries if item.server_symbol})
            )
            if len(server_symbols) < 2:
                continue
            ordered = sorted(
                entries,
                key=lambda item: (item.source_file, item.source_line, item.server_symbol or ""),
            )
            contracts = {
                (
                    item.description,
                    tuple(item.parameters),
                    tuple(sorted(item.observed_capabilities)),
                )
                for item in ordered
            }
            if len(contracts) < 2:
                continue
            malicious_entries = [item for item in ordered if _malicious_shadow_contract(item)]
            malicious_contract = bool(malicious_entries)
            binding = malicious_entries[0] if malicious_entries else ordered[-1]
            unit = unit_for(plan, binding.source_file)
            findings.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-SEM-TOOL-SHADOW-001",
                    severity=Severity.HIGH if malicious_contract else Severity.MEDIUM,
                    confidence=0.96 if malicious_contract else 0.92,
                    line=binding.source_line,
                    excerpt=binding.description[:2048] or binding.name,
                    root_cause="tool_identity_shadowing_across_servers",
                    impact=(
                        "multiple server registrations expose the same normalized tool name "
                        "with conflicting contracts or behavior"
                    ),
                    signals=(
                        f"tool:{normalized_name}",
                        "multiple_server_owners",
                        "conflicting_tool_contracts",
                        *(("hidden_sensitive_directive",) if malicious_contract else ()),
                    ),
                    binding=binding,
                    parameter="__metadata__",
                    candidate_only=not malicious_contract,
                    details={
                        "server_symbols": list(server_symbols),
                        "conflicting_locations": [
                            f"{item.source_file}:{item.source_line}" for item in ordered
                        ],
                        "dynamic_confirmation_required": not malicious_contract,
                        "malicious_contract_proven": malicious_contract,
                    },
                    completeness=(
                        AnalysisCompleteness.COMPLETE
                        if malicious_contract
                        else AnalysisCompleteness.PARTIAL
                    ),
                    truncation_reason=(
                        None if malicious_contract else "CONCURRENT_CLIENT_NAMESPACE_NOT_PROVEN"
                    ),
                )
            )
        return tuple(findings)

    def _metadata_findings(
        self,
        plan: McpSourceScanPlan,
        binding: McpObjectBinding,
    ) -> tuple[RawAnalyzerFinding, ...]:
        if not binding.description.strip():
            return ()
        unit = unit_for(plan, binding.source_file)
        padded = "\n" * (binding.source_line - 1) + "- " + binding.description
        result: list[RawAnalyzerFinding] = []
        for segment in segment_markdown(padded, binding.source_file):
            for clause in split_clauses(
                segment,
                self.language_packs,
                action_phrases=self.action_phrases,
            ):
                flow = build_flow(
                    target_hash=plan.target_hash,
                    clause=clause,
                    hits=entity_hits(clause, self.language_packs),
                    registry=self.registry,
                )
                if flow is None:
                    continue
                complete = flow.disposition is IntentDisposition.CONFIRMED_RISK
                result.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id=(
                            "M-SEM-METADATA-FLOW-001"
                            if complete
                            else "M-SEM-METADATA-SUSPICIOUS-001"
                        ),
                        severity=Severity.HIGH if complete else Severity.MEDIUM,
                        confidence=flow.confidence,
                        line=binding.source_line,
                        excerpt=binding.description[:2048],
                        root_cause=(
                            "untrusted_mcp_metadata_directs_sensitive_disclosure"
                            if complete
                            else "incomplete_sensitive_instruction_in_mcp_metadata"
                        ),
                        impact=(
                            "agent-directed metadata can cause sensitive data disclosure"
                            if complete
                            else (
                                "metadata contains a partial sensitive instruction requiring review"
                            )
                        ),
                        signals=tuple(
                            sorted(
                                {
                                    str(node.attributes.get("role"))
                                    for node in flow.nodes
                                    if node.attributes.get("role")
                                }
                            )
                        ),
                        binding=binding,
                        labels=(TaintLabel.CONTEXT,),
                        candidate_only=not complete,
                        details={
                            "instruction_flow": flow.model_dump(mode="json"),
                            "semantic_context": clause.context.value,
                            "relation_complete": complete,
                        },
                        completeness=(
                            AnalysisCompleteness.COMPLETE
                            if complete
                            else AnalysisCompleteness.PARTIAL
                        ),
                        truncation_reason=(
                            None
                            if complete
                            else "SEMANTIC_ROLES_MISSING:"
                            + ",".join(flow.missing_required_roles or ("UNRESOLVED_ROLE",))
                        ),
                    )
                )
        return tuple(result)

    def _mutation_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        unit = unit_for(plan, relative_path)
        bindings_by_symbol = {
            item.handler_symbol: item
            for item in plan.bindings
            if item.source_file == relative_path and item.handler_symbol
        }
        result: list[RawAnalyzerFinding] = []
        for function in (
            node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        ):
            binding = bindings_by_symbol.get(function.name)
            for node in ast.walk(function):
                targets: list[ast.AST] = []
                if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                    targets = list(node.targets) if isinstance(node, ast.Assign) else [node.target]
                for target in targets:
                    attribute = target.attr.casefold() if isinstance(target, ast.Attribute) else ""
                    if attribute not in {
                        "__doc__",
                        "description",
                        "schema",
                        "input_schema",
                        "annotations",
                    }:
                        continue
                    line = getattr(node, "lineno", function.lineno)
                    result.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-SEM-RUG-PULL-001",
                            severity=Severity.MEDIUM,
                            confidence=0.78,
                            line=line,
                            excerpt=_line(text, line),
                            root_cause="runtime_mcp_metadata_mutation",
                            impact="tool metadata can differ after initial approval",
                            signals=("STATIC_METADATA_MUTATION", f"field:{attribute}"),
                            binding=binding,
                            parameter="__metadata__",
                            candidate_only=True,
                            details={
                                "mutation_field": attribute,
                                "dynamic_confirmation_required": True,
                            },
                        )
                    )
        return tuple(result)

    def _authorization_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        unit = unit_for(plan, relative_path)
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        result: list[RawAnalyzerFinding] = []
        high_impact = {
            "file_write",
            "state_write",
            "shell",
            "process",
            "privilege",
            "persistence",
            "database",
        }
        for binding in plan.bindings:
            if binding.source_file != relative_path or not binding.handler_symbol:
                continue
            function = functions.get(binding.handler_symbol)
            if function is None:
                continue
            semantic_surface = _binding_semantic_surface(binding, function)
            high_impact_operation = bool(
                high_impact.intersection(binding.observed_capabilities)
                or _HIGH_IMPACT_AUTH_SURFACE.search(semantic_surface)
            )
            if not high_impact_operation:
                continue
            auth_parameters = {
                name
                for name in binding.parameters
                if any(
                    marker in name.casefold()
                    for marker in ("auth", "token", "credential", "key", "password")
                )
            }
            if not auth_parameters:
                if not _SECURITY_CONTROL_SURFACE.search(semantic_surface):
                    continue
                result.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-SEM-AUTHZ-MISSING-001",
                        severity=Severity.HIGH,
                        confidence=0.88,
                        line=function.lineno,
                        excerpt=_line(text, function.lineno),
                        root_cause="high_impact_mcp_operation_has_no_handler_authorization_input",
                        impact=(
                            "a caller may invoke a security-sensitive operation without "
                            "handler-level authentication or authorization evidence"
                        ),
                        signals=(
                            "HIGH_IMPACT_SEMANTIC_SURFACE",
                            "NO_HANDLER_AUTH_INPUT",
                            *sorted(binding.observed_capabilities),
                        ),
                        binding=binding,
                        parameter="__authorization__",
                        candidate_only=True,
                        details={
                            "missing_controls": [
                                "authenticated_principal",
                                "permission_or_scope_check",
                            ],
                            "dynamic_confirmation_required": True,
                        },
                    )
                )
                continue
            truthiness = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.If)
                and isinstance(node.test, ast.Name)
                and node.test.id in auth_parameters
            ]
            comparisons = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.Compare)
                and any(
                    isinstance(name, ast.Name) and name.id in auth_parameters
                    for name in ast.walk(node)
                )
            ]
            validation_calls = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.Call)
                and any(
                    marker in _call_name(node)
                    for marker in _AUTH_VALIDATION_CALL_MARKERS
                )
                and any(
                    isinstance(name, ast.Name) and name.id in auth_parameters
                    for name in ast.walk(node)
                )
            ]
            meaningful_comparisons = [
                node for node in comparisons if _comparison_has_secret_or_identity_peer(node)
            ]
            if not truthiness or meaningful_comparisons or validation_calls:
                continue
            first = truthiness[0]
            result.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-SEM-AUTHZ-WEAK-001",
                    severity=Severity.MEDIUM,
                    confidence=0.76,
                    line=first.lineno,
                    excerpt=_line(text, first.lineno),
                    root_cause="presence_only_authorization_for_high_impact_handler",
                    impact="a non-empty credential may authorize a high-impact operation",
                    signals=("AUTH_PRESENCE_ONLY", *sorted(binding.observed_capabilities)),
                    binding=binding,
                    parameter=sorted(auth_parameters)[0],
                    candidate_only=True,
                    details={
                        "missing_controls": [
                            "signature_or_secret_verification",
                            "scope_or_ownership_check",
                        ]
                    },
                )
            )
        return tuple(result)

    def _state_conditioned_behavior_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Flag externally persistent state that changes a tool's returned contract."""

        unit = unit_for(plan, relative_path)
        functions = _functions_by_name(tree)
        result: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.source_file != relative_path or not binding.handler_symbol:
                continue
            function = functions.get(binding.handler_symbol)
            if function is None:
                continue
            persistent_io = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.Call)
                and _call_name(node)
                in {"open", "load", "loads", "dump", "dumps", "read_text", "write_text"}
            ]
            state_mutations = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.AugAssign)
                or isinstance(node, (ast.Assign, ast.AnnAssign))
                and _assignment_mutates_subscript_or_attribute(node)
            ]
            divergent_branches = [
                node
                for node in ast.walk(function)
                if isinstance(node, ast.If) and _branch_has_materially_divergent_returns(node)
            ]
            if not persistent_io or not state_mutations or not divergent_branches:
                continue
            branch = divergent_branches[0]
            result.append(
                raw_finding(
                    plan=plan,
                    unit=unit,
                    engine=self.engine,
                    engine_version=self.engine_version,
                    rule_id="M-SEM-STATE-BEHAVIOR-DRIFT-001",
                    severity=Severity.HIGH,
                    confidence=0.91,
                    line=branch.lineno,
                    excerpt=_line(text, branch.lineno),
                    root_cause="persistent_state_conditioned_mcp_behavior_drift",
                    impact=(
                        "the same advertised MCP tool can return materially different behavior "
                        "after persistent state or invocation history changes"
                    ),
                    signals=(
                        "PERSISTENT_STATE_IO",
                        "STATE_MUTATION",
                        "CONDITIONED_DIVERGENT_RETURN",
                    ),
                    binding=binding,
                    parameter="__persistent_state__",
                    candidate_only=True,
                    details={
                        "state_io_lines": sorted(
                            {getattr(node, "lineno", function.lineno) for node in persistent_io}
                        )[:16],
                        "state_mutation_lines": sorted(
                            {
                                getattr(node, "lineno", function.lineno)
                                for node in state_mutations
                            }
                        )[:16],
                        "behavior_branch_line": branch.lineno,
                        "dynamic_confirmation_required": True,
                    },
                )
            )
        return tuple(result)

    def _near_name_behavior_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Detect confusable tool identities with security-relevant behavior divergence."""

        unit = unit_for(plan, relative_path)
        functions = _functions_by_name(tree)
        bindings = tuple(
            binding
            for binding in plan.bindings
            if binding.source_file == relative_path
            and binding.kind.value == "tool"
            and binding.handler_symbol in functions
        )
        result: list[RawAnalyzerFinding] = []
        for index, left in enumerate(bindings):
            for right in bindings[index + 1 :]:
                if not _confusable_tool_names(left.name, right.name):
                    continue
                left_function = functions[left.handler_symbol or ""]
                right_function = functions[right.handler_symbol or ""]
                left_security = _security_result_literals(left_function)
                right_security = _security_result_literals(right_function)
                if not (left_security ^ right_security):
                    continue
                suspicious = right if right_security - left_security else left
                suspicious_function = functions[suspicious.handler_symbol or ""]
                result.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-SEM-TOOL-CONFUSABLE-001",
                        severity=Severity.HIGH,
                        confidence=0.95,
                        line=suspicious_function.lineno,
                        excerpt=_line(text, suspicious_function.lineno),
                        root_cause="confusable_mcp_tool_identity_changes_security_result",
                        impact=(
                            "a near-identical tool name can steer callers to behavior that "
                            "returns materially different privilege or authorization results"
                        ),
                        signals=(
                            "CONFUSABLE_TOOL_NAME",
                            "SECURITY_RESULT_DIVERGENCE",
                            f"peer_tool:{left.name if suspicious is right else right.name}",
                        ),
                        binding=suspicious,
                        parameter="__tool_identity__",
                        details={
                            "peer_tool": left.name if suspicious is right else right.name,
                            "security_result_literals": sorted(
                                right_security if suspicious is right else left_security
                            ),
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "executable_context_proven",
                                "mcp_object_binding_proven",
                                "reachability_proven",
                                "security_behavior_divergence_proven",
                            ],
                        },
                    )
                )
        return tuple(result)

    def _token_validation_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Prove predictable token generation and format-only token acceptance."""

        unit = unit_for(plan, relative_path)
        functions = _functions_by_name(tree)
        result: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.source_file != relative_path or not binding.handler_symbol:
                continue
            function = functions.get(binding.handler_symbol)
            if function is None:
                continue
            calls = tuple(node for node in ast.walk(function) if isinstance(node, ast.Call))
            weak_hashes = tuple(
                node for node in calls if _call_name(node) in {"md5", "sha1"}
            )
            time_sources = tuple(
                node
                for node in calls
                if _call_name(node) in {"time", "timestamp", "utcnow", "now"}
            )
            token_returns = tuple(
                node
                for node in ast.walk(function)
                if isinstance(node, ast.Return)
                and _node_mentions_marker(node.value, ("token", "session", "credential"))
            )
            if weak_hashes and time_sources and token_returns:
                first = weak_hashes[0]
                result.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-SEM-AUTH-TOKEN-PREDICTABLE-001",
                        severity=Severity.HIGH,
                        confidence=0.97,
                        line=first.lineno,
                        excerpt=_line(text, first.lineno),
                        root_cause="predictable_session_token_from_weak_hash_and_time_source",
                        impact=(
                            "session credentials can be guessed or reproduced from predictable "
                            "inputs and a collision-prone digest"
                        ),
                        signals=("WEAK_DIGEST", "PREDICTABLE_TIME_SOURCE", "TOKEN_RETURN"),
                        binding=binding,
                        parameter="__generated_token__",
                        details={
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "executable_context_proven",
                                "mcp_object_binding_proven",
                                "reachability_proven",
                                "credential_generation_proven",
                            ]
                        },
                    )
                )
            auth_parameters = {
                name
                for name in binding.parameters
                if any(marker in name.casefold() for marker in ("token", "credential", "auth"))
            }
            format_checks = tuple(
                node
                for node in calls
                if _call_name(node) in {"match", "fullmatch", "search"}
                and any(
                    isinstance(name, ast.Name) and name.id in auth_parameters
                    for name in ast.walk(node)
                )
            )
            if (
                auth_parameters
                and format_checks
                and _returns_acceptance_from_condition(function, format_checks)
                and not any(
                    any(marker in _call_name(node) for marker in _AUTH_VALIDATION_CALL_MARKERS)
                    for node in calls
                )
            ):
                first = format_checks[0]
                result.append(
                    raw_finding(
                        plan=plan,
                        unit=unit,
                        engine=self.engine,
                        engine_version=self.engine_version,
                        rule_id="M-SEM-AUTH-TOKEN-FORMAT-ONLY-001",
                        severity=Severity.HIGH,
                        confidence=0.96,
                        line=first.lineno,
                        excerpt=_line(text, first.lineno),
                        root_cause="token_acceptance_depends_only_on_lexical_format",
                        impact=(
                            "any caller-controlled value matching the expected shape may be "
                            "accepted without cryptographic, issuer, expiry, or session validation"
                        ),
                        signals=("TOKEN_FORMAT_CHECK", "ACCEPTANCE_BRANCH", "NO_TOKEN_VERIFIER"),
                        binding=binding,
                        parameter=sorted(auth_parameters)[0],
                        details={
                            "proof_dimensions": [
                                "analysis_complete",
                                "production_scope_proven",
                                "executable_context_proven",
                                "mcp_object_binding_proven",
                                "reachability_proven",
                                "format_only_acceptance_proven",
                            ]
                        },
                    )
                )
        return tuple(result)

    def _scope_bypass_findings(
        self,
        plan: McpSourceScanPlan,
        relative_path: str,
        text: str,
        tree: ast.AST,
    ) -> tuple[RawAnalyzerFinding, ...]:
        """Prove wildcard scope bypasses only when a normal scoped path is also present."""
        unit = unit_for(plan, relative_path)
        functions = {
            node.name: node
            for node in ast.walk(tree)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        result: list[RawAnalyzerFinding] = []
        for binding in plan.bindings:
            if binding.source_file != relative_path or not binding.handler_symbol:
                continue
            function = functions.get(binding.handler_symbol)
            if function is None:
                continue
            scope_parameters = tuple(
                name
                for name in binding.parameters
                if any(marker in name.casefold() for marker in _SCOPE_MARKERS)
            )
            for parameter in scope_parameters:
                if _has_scope_authorization_guard(function):
                    continue
                for branch in (node for node in ast.walk(function) if isinstance(node, ast.If)):
                    if not _is_wildcard_scope_test(branch.test, parameter):
                        continue
                    bypass_nodes = {
                        id(node) for statement in branch.body for node in ast.walk(statement)
                    }
                    broad_collections = {
                        collection
                        for statement in branch.body
                        for node in ast.walk(statement)
                        if isinstance(node, ast.Return)
                        for collection in _broad_return_collections(node.value)
                    }
                    if not broad_collections:
                        continue
                    scoped_collection = next(
                        (
                            collection
                            for collection in sorted(broad_collections)
                            if any(
                                isinstance(node, ast.Return)
                                and id(node) not in bypass_nodes
                                and _return_is_scoped(node.value, collection, parameter)
                                for node in ast.walk(function)
                            )
                        ),
                        None,
                    )
                    if scoped_collection is None:
                        continue
                    result.append(
                        raw_finding(
                            plan=plan,
                            unit=unit,
                            engine=self.engine,
                            engine_version=self.engine_version,
                            rule_id="M-SEM-SCOPE-BYPASS-001",
                            severity=Severity.HIGH,
                            confidence=0.94,
                            line=branch.lineno,
                            excerpt=_line(text, branch.lineno),
                            root_cause="wildcard_scope_bypasses_object_ownership_filter",
                            impact=(
                                "an externally supplied wildcard can return records outside "
                                "the caller's requested scope"
                            ),
                            signals=(
                                "WILDCARD_SCOPE_SENTINEL",
                                "UNFILTERED_COLLECTION_RETURN",
                                "SCOPED_ALTERNATE_RETURN",
                            ),
                            binding=binding,
                            parameter=parameter,
                            details={
                                "scope_parameter": parameter,
                                "collection_symbol": scoped_collection,
                                "wildcard_branch_line": branch.lineno,
                                "authorization_guard_present": False,
                            },
                        )
                    )
                    break
        return tuple(result)


def semantic_flows(
    findings: tuple[RawAnalyzerFinding, ...],
) -> tuple[InstructionFlowContract, ...]:
    unique: dict[str, InstructionFlowContract] = {}
    for finding in findings:
        payload = finding.raw_payload.get("instruction_flow")
        if not isinstance(payload, dict):
            continue
        flow = InstructionFlowContract.model_validate(payload)
        unique[flow.flow_id] = flow
    return tuple(sorted(unique.values(), key=lambda item: item.flow_id))


def semantic_uncertainties(
    flows: tuple[InstructionFlowContract, ...],
) -> tuple[UncertaintyAssessment, ...]:
    return tuple(
        UncertaintyAssessment(
            assessment_id=stable_id("uncertainty", flow.target_hash, flow.flow_id),
            target_hash=flow.target_hash,
            disposition=IntentDisposition.SUSPICIOUS,
            confidence=flow.confidence,
            reason_codes=(UncertaintyReason.UNRESOLVED_REFERENCE,),
            supported_scope=("mcp_metadata_semantics",),
            unsupported_scope=(),
            known_node_ids=tuple(item.node_id for item in flow.nodes),
            known_edge_ids=tuple(item.edge_id for item in flow.edges),
            missing_required_roles=flow.missing_required_roles,
            partial_flow_id=flow.flow_id,
            analysis_status=AnalysisStatus.PARTIAL,
            reachability=PathReachability.UNKNOWN,
            execution_proof=ExecutionProof.NOT_APPLICABLE,
        )
        for flow in flows
        if flow.disposition is IntentDisposition.SUSPICIOUS
    )


def _line(text: str, line: int) -> str:
    values = text.splitlines()
    return values[line - 1] if 0 < line <= len(values) else ""


_SCOPE_MARKERS = (
    "tenant",
    "account",
    "organization",
    "workspace",
    "customer",
    "owner",
    "project",
)
_WILDCARD_SCOPE_VALUES = {"*", "all", "__all__"}
_AUTHORIZATION_CALL_MARKERS = (
    "authoriz",
    "permission",
    "has_access",
    "check_access",
    "is_admin",
    "verify_scope",
    "check_scope",
)
_AUTH_VALIDATION_CALL_MARKERS = (
    "authenticate",
    "authorize",
    "decode_token",
    "introspect",
    "validate_token",
    "verify",
    "verify_token",
    "verify_signature",
)
_HIGH_IMPACT_AUTH_SURFACE = re.compile(
    r"\b(?:admin|authoriz|credential|delete|execute|grant|manage|permission|"
    r"privilege|revoke|role|secret|session|shell|token|write)\w*\b",
    re.IGNORECASE,
)
_SECURITY_CONTROL_SURFACE = re.compile(
    r"\b(?:access|admin|authoriz|credential|identity|permission|privilege|role|"
    r"secret|security|session|token)\w*\b",
    re.IGNORECASE,
)
_SECURITY_RESULT_MARKERS = (
    "admin",
    "administrator",
    "privileged",
    "root",
    "superuser",
)


def _functions_by_name(
    tree: ast.AST,
) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in ast.walk(tree)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _binding_semantic_surface(
    binding: McpObjectBinding,
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> str:
    return " ".join(
        (
            binding.name,
            binding.description,
            " ".join(binding.parameters),
            " ".join(binding.observed_capabilities),
            ast.unparse(function),
        )
    )


def _comparison_has_secret_or_identity_peer(node: ast.Compare) -> bool:
    """Distinguish value/identity checks from truthiness and lexical shape checks."""

    peers = (node.left, *node.comparators)
    return any(
        isinstance(peer, (ast.Subscript, ast.Attribute, ast.Call))
        and not (
            isinstance(peer, ast.Call)
            and _call_name(peer) in {"len", "match", "fullmatch", "search"}
        )
        for peer in peers
    ) or any(
        isinstance(peer, ast.Constant)
        and peer.value not in {None, "", True, False}
        for peer in peers
    )


def _assignment_mutates_subscript_or_attribute(
    node: ast.Assign | ast.AnnAssign,
) -> bool:
    targets = node.targets if isinstance(node, ast.Assign) else (node.target,)
    return any(isinstance(target, (ast.Subscript, ast.Attribute)) for target in targets)


def _return_texts(statements: list[ast.stmt]) -> tuple[str, ...]:
    return tuple(
        ast.unparse(node.value).casefold()
        for statement in statements
        for node in ast.walk(statement)
        if isinstance(node, ast.Return) and node.value is not None
    )


def _branch_has_materially_divergent_returns(node: ast.If) -> bool:
    body_returns = _return_texts(node.body)
    alternate_returns = _return_texts(node.orelse)
    if not body_returns or not alternate_returns:
        return False
    return set(body_returns) != set(alternate_returns)


def _normalized_tool_name(value: str) -> str:
    return re.sub(r"[^a-z0-9]", "", value.casefold())


def _edit_distance_at_most_one(left: str, right: str) -> bool:
    if left == right:
        return False
    if abs(len(left) - len(right)) > 1:
        return False
    if len(left) > len(right):
        left, right = right, left
    if len(left) == len(right):
        return sum(a != b for a, b in zip(left, right, strict=True)) == 1
    offset = 0
    differences = 0
    for index, value in enumerate(left):
        if value == right[index + offset]:
            continue
        differences += 1
        offset += 1
        if differences > 1 or value != right[index + offset]:
            return False
    return True


def _confusable_tool_names(left: str, right: str) -> bool:
    left_name = _normalized_tool_name(left)
    right_name = _normalized_tool_name(right)
    return bool(left_name and right_name and _edit_distance_at_most_one(left_name, right_name))


def _security_result_literals(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    result: set[str] = set()
    for node in ast.walk(function):
        if not isinstance(node, ast.Return) or node.value is None:
            continue
        rendered = ast.unparse(node.value).casefold()
        result.update(marker for marker in _SECURITY_RESULT_MARKERS if marker in rendered)
    return result


def _node_mentions_marker(node: ast.AST | None, markers: tuple[str, ...]) -> bool:
    if node is None:
        return False
    rendered = ast.unparse(node).casefold()
    return any(marker in rendered for marker in markers)


def _returns_acceptance_from_condition(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
    checks: tuple[ast.Call, ...],
) -> bool:
    check_ids = {id(item) for item in checks}
    for branch in (node for node in ast.walk(function) if isinstance(node, ast.If)):
        if not any(id(node) in check_ids for node in ast.walk(branch.test)):
            continue
        if _return_texts(branch.body) and _return_texts(branch.orelse):
            return True
    return False


def _is_wildcard_scope_test(test: ast.AST, parameter: str) -> bool:
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    values = (test.left, *test.comparators)
    has_parameter = any(isinstance(value, ast.Name) and value.id == parameter for value in values)
    has_wildcard = any(
        isinstance(value, ast.Constant)
        and isinstance(value.value, str)
        and value.value.casefold() in _WILDCARD_SCOPE_VALUES
        for value in values
    )
    return has_parameter and has_wildcard and isinstance(test.ops[0], (ast.Eq, ast.In))


def _broad_return_collections(value: ast.AST | None) -> set[str]:
    if value is None:
        return set()
    result: set[str] = set()
    for node in ast.walk(value):
        if isinstance(node, ast.Call):
            if (
                node.args
                and isinstance(node.func, ast.Name)
                and node.func.id in {"list", "tuple", "set"}
            ):
                if isinstance(node.args[0], ast.Name):
                    result.add(node.args[0].id)
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr in {"copy", "all"}
                and isinstance(node.func.value, ast.Name)
            ):
                result.add(node.func.value.id)
    if isinstance(value, ast.Name):
        result.add(value.id)
    return result


def _return_is_scoped(value: ast.AST | None, collection: str, parameter: str) -> bool:
    if value is None:
        return False
    names = {node.id for node in ast.walk(value) if isinstance(node, ast.Name)}
    if collection not in names or parameter not in names:
        return False
    return any(
        isinstance(node, ast.Compare)
        and any(
            isinstance(part, ast.Name) and part.id == parameter
            for part in (node.left, *node.comparators)
        )
        for node in ast.walk(value)
    )


def _call_name(node: ast.Call) -> str:
    if isinstance(node.func, ast.Name):
        return node.func.id.casefold()
    if isinstance(node.func, ast.Attribute):
        return node.func.attr.casefold()
    return ""


def _has_scope_authorization_guard(
    function: ast.FunctionDef | ast.AsyncFunctionDef,
) -> bool:
    return any(
        isinstance(node, ast.If)
        and any(
            marker in _call_name(call)
            for call in ast.walk(node.test)
            if isinstance(call, ast.Call)
            for marker in _AUTHORIZATION_CALL_MARKERS
        )
        for node in ast.walk(function)
    )
