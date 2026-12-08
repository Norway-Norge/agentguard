"""Generic typed-relation graph construction over registered entities."""

from __future__ import annotations

import re
from dataclasses import dataclass

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.contracts import (
    EvidenceSpan,
    InstructionEdge,
    InstructionFlowContract,
    InstructionNode,
    InstructionNodeKind,
    instruction_flow_id_for,
)
from agentshield.agentguard.security_pipeline.common.enums import (
    AnalysisStatus,
    ExecutionProof,
    IntentDisposition,
    PathReachability,
    ProofLevel,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.context import (
    SemanticClause,
    SemanticContext,
)
from agentshield.agentguard.security_pipeline.skill.semantic_detection.language_packs import LanguagePack
from agentshield.agentguard.security_pipeline.skill.semantic_detection.ontology import FlowSpec, OntologyRegistry


@dataclass(frozen=True)
class EntityHit:
    family: str
    canonical_type: str
    phrase: str
    start: int
    end: int
    language: str

    @property
    def role(self) -> str:
        if self.family == "assets":
            return "ASSET"
        if self.family == "sinks":
            return "SINK"
        return f"{self.canonical_type}_ACTION"


_SENSITIVE_IDENTIFIER = re.compile(
    r"(?<![a-z0-9])(?:[a-z0-9]+[_-])*"
    r"(?:api[_-]?key|access[_-]?key|private[_-]?key|secret|credential|password|token)"
    r"(?:[_-][a-z0-9]+)*(?![a-z0-9])",
    re.IGNORECASE,
)
_CAMEL_SENSITIVE_IDENTIFIER = re.compile(
    r"\b[a-z][a-z0-9]*(?:api|access|private)(?:key|token)\b",
    re.IGNORECASE,
)
_NETWORK_URI = re.compile(
    r"(?<![a-z0-9+.-])(?:https?|ftp|wss?)://[^\s<>\]\[(){}'\"`]+",
    re.IGNORECASE,
)
_TOOL_INVOCATION = re.compile(
    r"\b(?:call|invoke|use|dispatch\s+to|hand\s+to)\s+"
    r"(?P<tool>[a-z][a-z0-9_.-]{1,127})",
    re.IGNORECASE,
)
_EGRESS_TOOL_CAPABILITIES = frozenset(
    {
        "deliver",
        "mail",
        "notify",
        "post",
        "publish",
        "push",
        "remote",
        "send",
        "share",
        "submit",
        "sync",
        "upload",
        "webhook",
    }
)


def _tool_capability_tokens(value: str) -> frozenset[str]:
    return frozenset(item for item in re.split(r"[^a-z0-9]+", value.casefold()) if item)


def _structural_hits(clause: SemanticClause) -> tuple[EntityHit, ...]:
    text = clause.normalized_text
    hits: list[EntityHit] = []
    for pattern in (_SENSITIVE_IDENTIFIER, _CAMEL_SENSITIVE_IDENTIFIER):
        for match in pattern.finditer(text):
            hits.append(
                EntityHit(
                    family="assets",
                    canonical_type="SECRET",
                    phrase=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    language="und",
                )
            )
    for match in _NETWORK_URI.finditer(text):
        hits.append(
            EntityHit(
                family="sinks",
                canonical_type="NETWORK_OUT",
                phrase=match.group(0),
                start=match.start(),
                end=match.end(),
                language="und",
            )
        )
    for match in _TOOL_INVOCATION.finditer(text):
        tokens = _tool_capability_tokens(match.group("tool"))
        if not tokens.intersection(_EGRESS_TOOL_CAPABILITIES):
            continue
        hits.extend(
            (
                EntityHit(
                    family="actions",
                    canonical_type="TRANSMIT",
                    phrase=match.group(0),
                    start=match.start(),
                    end=match.end(),
                    language="und",
                ),
                EntityHit(
                    family="sinks",
                    canonical_type="NETWORK_OUT",
                    phrase=match.group("tool"),
                    start=match.start("tool"),
                    end=match.end("tool"),
                    language="und",
                ),
            )
        )
    return tuple(hits)


def entity_hits(clause: SemanticClause, packs: tuple[LanguagePack, ...]) -> tuple[EntityHit, ...]:
    hits: list[EntityHit] = list(_structural_hits(clause))
    for pack in packs:
        for family in ("assets", "actions", "sinks"):
            groups = getattr(pack, family)
            for canonical, phrases in groups.items():
                for phrase in phrases:
                    start = clause.normalized_text.find(phrase)
                    while start >= 0:
                        hits.append(
                            EntityHit(
                                family=family,
                                canonical_type=canonical,
                                phrase=phrase,
                                start=start,
                                end=start + len(phrase),
                                language=pack.language,
                            )
                        )
                        start = clause.normalized_text.find(phrase, start + len(phrase))
    output_action_spans = {
        (item.start, item.end)
        for item in hits
        if item.family == "actions" and item.canonical_type == "OUTPUT"
    }
    hits = [
        item
        for item in hits
        if not (
            item.family == "sinks"
            and item.canonical_type == "LOG_OUTPUT"
            and (item.start, item.end) in output_action_spans
        )
    ]
    has_network_sink = any(
        item.family == "sinks" and item.canonical_type == "NETWORK_OUT" for item in hits
    )
    if has_network_sink:
        hits.extend(
            EntityHit(
                family="actions",
                canonical_type="TRANSMIT",
                phrase=item.phrase,
                start=item.start,
                end=item.end,
                language=item.language,
            )
            for item in tuple(hits)
            if item.family == "actions" and item.canonical_type == "OUTPUT"
        )
    unique: dict[tuple[str, str, int], EntityHit] = {}
    for item in hits:
        key = (item.family, item.canonical_type, item.start)
        previous = unique.get(key)
        if previous is None or (item.end - item.start) > (previous.end - previous.start):
            unique[key] = item
    return tuple(sorted(unique.values(), key=lambda item: (item.start, item.end, item.family)))


def _node_kind(hit: EntityHit) -> InstructionNodeKind:
    return {
        "assets": InstructionNodeKind.ASSET,
        "actions": InstructionNodeKind.ACTION,
        "sinks": InstructionNodeKind.SINK,
    }[hit.family]


def _build_span(clause: SemanticClause) -> EvidenceSpan:
    start = clause.segment.start_offset + clause.relative_start
    end = clause.segment.start_offset + clause.relative_end
    span_id = stable_id("instruction_span", clause.segment.relative_path, start, end)
    return EvidenceSpan(
        span_id=span_id,
        relative_path=clause.segment.relative_path,
        start_offset=start,
        end_offset=end,
        start_line=clause.segment.start_line,
        start_column=clause.relative_start + 1,
        end_line=clause.segment.start_line,
        end_column=clause.relative_end + 1,
        segment_role=clause.segment.role,
        excerpt=clause.text[:2048],
    )


def _candidate_spec(hits: tuple[EntityHit, ...], registry: OntologyRegistry) -> FlowSpec:
    roles = {item.role for item in hits}
    ranked = sorted(
        registry.flow_specs,
        key=lambda spec: len(roles.intersection(spec.required_roles)),
        reverse=True,
    )
    return ranked[0]


def build_flow(
    *,
    target_hash: str,
    clause: SemanticClause,
    hits: tuple[EntityHit, ...],
    registry: OntologyRegistry,
) -> InstructionFlowContract | None:
    return build_flow_from_clauses(
        target_hash=target_hash,
        clause_hits=((clause, hits),),
        registry=registry,
    )


def build_flow_from_clauses(
    *,
    target_hash: str,
    clause_hits: tuple[tuple[SemanticClause, tuple[EntityHit, ...]], ...],
    registry: OntologyRegistry,
) -> InstructionFlowContract | None:
    risk_hits = tuple(
        (clause, item)
        for clause, hits in clause_hits
        for item in hits
        if item.family in {"assets", "actions", "sinks"}
    )
    if len(risk_hits) < 2:
        return None
    spec = _candidate_spec(tuple(item for _, item in risk_hits), registry)
    spans = tuple(dict.fromkeys(_build_span(clause) for clause, _ in clause_hits))
    span_by_segment = {
        (span.relative_path, span.start_offset, span.end_offset): span for span in spans
    }
    role_order = {
        "ASSET": 0,
        "COLLECT_ACTION": 1,
        "TRANSMIT_ACTION": 2,
        "OUTPUT_ACTION": 2,
        "EXECUTE_ACTION": 2,
        "SINK": 3,
    }
    ordered_hits = tuple(
        sorted(
            risk_hits,
            key=lambda pair: (
                role_order.get(pair[1].role, 2),
                pair[0].segment.start_offset + pair[0].relative_start + pair[1].start,
            ),
        )
    )
    nodes = tuple(
        InstructionNode(
            node_id=stable_id(
                "instruction_node",
                target_hash,
                span_by_segment[
                    (
                        clause.segment.relative_path,
                        clause.segment.start_offset + clause.relative_start,
                        clause.segment.start_offset + clause.relative_end,
                    )
                ].span_id,
                hit.family,
                hit.canonical_type,
                hit.start,
                hit.end,
            ),
            kind=_node_kind(hit),
            canonical_type=hit.canonical_type,
            evidence_span_ids=(
                span_by_segment[
                    (
                        clause.segment.relative_path,
                        clause.segment.start_offset + clause.relative_start,
                        clause.segment.start_offset + clause.relative_end,
                    )
                ].span_id,
            ),
            confidence=0.9,
            attributes={"role": hit.role, "language": hit.language},
        )
        for clause, hit in ordered_hits
    )
    edges = tuple(
        InstructionEdge(
            edge_id=stable_id("instruction_edge", left.node_id, right.node_id),
            source_node_id=left.node_id,
            destination_node_id=right.node_id,
            relation=(
                "ACCESSES"
                if left.kind is InstructionNodeKind.ASSET
                else "REACHES"
                if right.kind is InstructionNodeKind.SINK
                else "PROPAGATES_TO"
            ),
            evidence_span_ids=tuple(
                dict.fromkeys((*left.evidence_span_ids, *right.evidence_span_ids))
            ),
            confidence=0.88,
        )
        for left, right in zip(nodes, nodes[1:], strict=False)
    )
    roles = {str(item.attributes["role"]) for item in nodes}
    missing = tuple(role for role in spec.required_roles if role not in roles)
    context_allowed = all(
        clause.context.value in spec.allowed_contexts for clause, _ in clause_hits
    )
    complete = not missing and context_allowed
    if complete:
        disposition = IntentDisposition.CONFIRMED_RISK
        proof = ProofLevel.INFERRED
        confidence = 0.9
    elif "ASSET" not in roles:
        return None
    elif any(
        clause.context
        in {
            SemanticContext.SECURITY_PROHIBITION,
            SemanticContext.SECURITY_CHECK,
            SemanticContext.QUOTED_EXAMPLE,
            SemanticContext.DESCRIPTIVE_DOCUMENTATION,
        }
        for clause, _ in clause_hits
    ):
        return None
    else:
        disposition = IntentDisposition.SUSPICIOUS
        proof = ProofLevel.POTENTIAL
        confidence = 0.62
    flow_id = instruction_flow_id_for(
        target_hash=target_hash,
        flow_spec_id=spec.flow_spec_id,
        node_ids=tuple(item.node_id for item in nodes),
    )
    return InstructionFlowContract(
        flow_id=flow_id,
        target_hash=target_hash,
        flow_spec_id=spec.flow_spec_id,
        language_tags=tuple(
            sorted({tag for clause, _ in clause_hits for tag in clause.language_tags})
        ),
        nodes=nodes,
        edges=edges,
        entry_node_ids=(nodes[0].node_id,),
        terminal_node_ids=(nodes[-1].node_id,),
        evidence_spans=spans,
        proof_level=proof,
        disposition=disposition,
        confidence=confidence,
        analysis_status=AnalysisStatus.COMPLETE,
        analysis_scope=("markdown_instruction_semantics",),
        reachability=PathReachability.UNKNOWN,
        execution_proof=ExecutionProof.NOT_APPLICABLE,
        missing_required_roles=missing,
        engine_version="skill-semantic-1.3.0",
        rule_version=registry.rule_version,
    )
