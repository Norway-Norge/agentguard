"""Bounded, deterministic function summaries for registered flow shapes."""

from __future__ import annotations

import ast
from enum import StrEnum

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.input_context.models import Sha256


class SummaryFlow(StrEnum):
    PARAMETER_TO_RETURN = "PARAMETER_TO_RETURN"
    PARAMETER_TO_SINK = "PARAMETER_TO_SINK"
    SOURCE_TO_RETURN = "SOURCE_TO_RETURN"
    INTERNAL_TREATMENT = "INTERNAL_TREATMENT"


class FunctionSummary(ContractModel):
    function_name: str = Field(min_length=1)
    target_hash: Sha256
    function_hash: Sha256
    rule_version: str = Field(min_length=1)
    cache_key: Sha256
    flows: tuple[SummaryFlow, ...]
    parameter_names: tuple[str, ...]
    sink_names: tuple[str, ...]
    source_names: tuple[str, ...]
    treatment_names: tuple[str, ...]
    unknown_calls: tuple[str, ...]
    analysis_complete: bool
    truncation_reason: str | None = None


class FunctionSummaryCache:
    def __init__(self) -> None:
        self._items: dict[str, FunctionSummary] = {}

    def get(self, cache_key: str) -> FunctionSummary | None:
        return self._items.get(cache_key)

    def put(self, summary: FunctionSummary) -> None:
        self._items[summary.cache_key] = summary


def _call_name(node: ast.Call) -> str | None:
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        parts = [node.func.attr]
        value = node.func.value
        while isinstance(value, ast.Attribute):
            parts.append(value.attr)
            value = value.value
        if isinstance(value, ast.Name):
            parts.append(value.id)
            return ".".join(reversed(parts))
    return None


def summarize_functions(
    source: str,
    *,
    target_hash: str = "0" * 64,
    rule_version: str = "skill-rules-1.2.0",
    source_names: frozenset[str] = frozenset(),
    sink_names: frozenset[str] = frozenset(),
    treatment_names: frozenset[str] = frozenset(),
    node_budget: int = 5000,
    max_depth: int = 4,
) -> tuple[FunctionSummary, ...]:
    if node_budget < 1 or max_depth < 1:
        raise ValueError("summary budgets must be positive")
    tree = ast.parse(source)
    functions = tuple(
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    )
    local_names = {item.name for item in functions}
    summaries: list[FunctionSummary] = []
    for function in functions:
        walked = tuple(ast.walk(function))
        nodes = walked[:node_budget]
        budget_truncated = len(walked) > node_budget
        parameters = tuple(item.arg for item in (*function.args.posonlyargs, *function.args.args))
        calls = tuple(
            (node, name)
            for node in nodes
            if isinstance(node, ast.Call) and (name := _call_name(node)) is not None
        )
        recursive = any(name == function.name for _, name in calls)
        returned_names = {
            item.id
            for node in nodes
            if isinstance(node, ast.Return) and node.value is not None
            for item in ast.walk(node.value)
            if isinstance(item, ast.Name)
        }
        returned_calls = {
            name
            for node in nodes
            if isinstance(node, ast.Return) and node.value is not None
            for item in ast.walk(node.value)
            if isinstance(item, ast.Call) and (name := _call_name(item)) is not None
        }
        matched_sinks = tuple(
            sorted(
                {
                    name
                    for call, name in calls
                    if name in sink_names
                    and any(
                        isinstance(argument, ast.Name) and argument.id in parameters
                        for argument in (*call.args, *(item.value for item in call.keywords))
                    )
                }
            )
        )
        matched_sources = tuple(sorted(returned_calls.intersection(source_names)))
        matched_treatments = tuple(sorted({name for _, name in calls if name in treatment_names}))
        flows: list[SummaryFlow] = []
        if set(parameters).intersection(returned_names):
            flows.append(SummaryFlow.PARAMETER_TO_RETURN)
        if matched_sinks:
            flows.append(SummaryFlow.PARAMETER_TO_SINK)
        if matched_sources:
            flows.append(SummaryFlow.SOURCE_TO_RETURN)
        if matched_treatments:
            flows.append(SummaryFlow.INTERNAL_TREATMENT)
        known_calls = source_names | sink_names | treatment_names | local_names
        unknown_calls = tuple(sorted({name for _, name in calls if name not in known_calls}))
        function_hash = canonical_sha256(ast.dump(function, include_attributes=False))
        cache_key = canonical_sha256(
            {
                "target_hash": target_hash,
                "function_name": function.name,
                "function_hash": function_hash,
                "rule_version": rule_version,
                "node_budget": node_budget,
                "max_depth": max_depth,
            }
        )
        reasons = tuple(
            reason
            for condition, reason in (
                (budget_truncated, "node budget exceeded"),
                (recursive, "recursive summary requires conservative truncation"),
            )
            if condition
        )
        summaries.append(
            FunctionSummary(
                function_name=function.name,
                target_hash=target_hash,
                function_hash=function_hash,
                rule_version=rule_version,
                cache_key=cache_key,
                flows=tuple(flows),
                parameter_names=parameters,
                sink_names=matched_sinks,
                source_names=matched_sources,
                treatment_names=matched_treatments,
                unknown_calls=unknown_calls,
                analysis_complete=not reasons,
                truncation_reason="; ".join(reasons) if reasons else None,
            )
        )
    return tuple(summaries)
