"""Bounded LLM review with immutable Findings and deterministic fallback."""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Lock

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract
from agentshield.agentguard.security_pipeline.common.enums import IntentDisposition
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.platform.llm.base import (
    LlmProvider,
    LlmPurpose,
    classify_llm_error,
)
from agentshield.agentguard.security_pipeline.platform.llm.redaction import redact_llm_text
from agentshield.agentguard.security_pipeline.platform.llm.review.mcp_prompts import (
    MCP_REVIEW_PROMPT_VERSION,
    MCP_REVIEW_SYSTEM_PROMPT,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.prompts import (
    REVIEW_PROMPT_VERSION as SKILL_REVIEW_PROMPT_VERSION,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.prompts import (
    REVIEW_SYSTEM_PROMPT as SKILL_REVIEW_SYSTEM_PROMPT,
)
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import (
    LlmDetectionReview,
    LlmDetectionReviewBatch,
    LlmReviewStatus,
    LlmReviewVerdict,
    ReviewFindingInput,
    SupplyChainIntentDeviation,
    SupplyChainReachability,
    SupplyChainReviewContext,
    SupplyChainSemanticVerdict,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import LlmReview, LlmVerdict


def _review_batches(
    inputs: tuple[ReviewFindingInput, ...],
    *,
    max_items: int,
    max_prompt_tokens: int,
) -> tuple[tuple[ReviewFindingInput, ...], ...]:
    batches: list[tuple[ReviewFindingInput, ...]] = []
    current: list[ReviewFindingInput] = []
    estimated_tokens = 0
    for item in inputs:
        item_tokens = max(1, len(item.model_dump_json()) // 4)
        if current and (
            len(current) >= max_items or estimated_tokens + item_tokens > max_prompt_tokens
        ):
            batches.append(tuple(current))
            current = []
            estimated_tokens = 0
        current.append(item)
        estimated_tokens += item_tokens
    if current:
        batches.append(tuple(current))
    return tuple(batches)


def _normalize_subject_ids(
    inputs: tuple[ReviewFindingInput, ...],
) -> tuple[tuple[ReviewFindingInput, ...], tuple[str, ...]]:
    """Keep LLM subjects unique without changing immutable Finding identifiers.

    Exact duplicate projections are collapsed.  If two different subject
    projections carry the same identifier, the later projection receives a
    deterministic internal review identifier.  Formal Finding IDs remain
    unchanged, so Gate review mapping continues to use the scanner-owned ID.
    """

    normalized: list[ReviewFindingInput] = []
    first_by_id: dict[str, ReviewFindingInput] = {}
    used_ids: set[str] = set()
    collisions: set[str] = set()
    for index, item in enumerate(inputs):
        original_id = item.finding_id
        first = first_by_id.get(original_id)
        if first is None:
            first_by_id[original_id] = item
            used_ids.add(original_id)
            normalized.append(item)
            continue
        collisions.add(original_id)
        if item == first:
            continue
        alias = stable_id(
            "llm_review_subject_alias",
            original_id,
            item.subject_kind,
            index,
            item.model_dump(mode="json"),
        )
        while alias in used_ids:
            alias = stable_id("llm_review_subject_alias", alias, index)
        used_ids.add(alias)
        normalized.append(item.model_copy(update={"finding_id": alias}))
    return tuple(normalized), tuple(sorted(collisions))


def _finding_attack_path(finding: Finding) -> tuple[str, ...]:
    path = finding.taint_path
    if path is None:
        return ()
    return (
        f"SOURCE:{path.source.endpoint_type}:{path.source.location}",
        *(
            f"{step.kind.value.upper()}:{step.location}:"
            f"{step.input_state.value}->{step.output_state.value}:"
            f"proof={step.proof_status.value}"
            for step in path.steps
        ),
        f"SINK:{path.sink.endpoint_type}:{path.sink.location}",
    )


def _finding_controls(finding: Finding) -> tuple[str, ...]:
    controls = list(finding.mitigations)
    if finding.taint_path is not None:
        controls.extend(
            f"{step.kind.value}:{step.location}:proof={step.proof_status.value}:"
            f"preconditions={','.join(step.preconditions)}"
            for step in finding.taint_path.steps
            if step.kind.value in {"guard", "validator", "sanitizer", "declassifier"}
        )
    return tuple(dict.fromkeys(redact_llm_text(item[:1_000]) for item in controls if item))


def _finding_counter_evidence(finding: Finding) -> tuple[str, ...]:
    values: list[str] = []
    if finding.context_assessment is not None:
        values.extend(finding.context_assessment.reason_codes)
        if finding.context_assessment.decision_suppressed:
            values.append("static_context_assessment_suppressed_decision")
    for evidence in finding.evidence:
        candidate = evidence.normalized_payload.get("counter_evidence")
        if isinstance(candidate, str):
            values.append(candidate)
        elif isinstance(candidate, (list, tuple)):
            values.extend(str(item) for item in candidate if isinstance(item, (str, int, float)))
    return tuple(dict.fromkeys(redact_llm_text(item[:1_000]) for item in values if item))


def _finding_source_symbols(finding: Finding) -> tuple[str, ...]:
    return tuple(
        f"{item.relative_path}:{item.start_line}:"
        f"{item.qualified_name}:role={item.role.value}:"
        f"tool={item.mcp_tool_name or ''}:"
        f"excerpt={redact_llm_text(item.source_excerpt or '')}"
        for item in finding.source_symbols
    )


def _validate_review_response(
    raw: dict[str, object],
    inputs: tuple[ReviewFindingInput, ...],
    model: str,
    supply_chain_context: SupplyChainReviewContext | None = None,
    prompt_version: str = SKILL_REVIEW_PROMPT_VERSION,
) -> tuple[LlmDetectionReview, ...]:
    if set(raw) != {"reviews"}:
        raise ValueError("review response contains unknown or missing top-level fields")
    raw_reviews = raw.get("reviews")
    if not isinstance(raw_reviews, list):
        raise ValueError("review response requires a reviews array")
    allowed = {item.finding_id: set(item.evidence_refs) for item in inputs}
    reviews = tuple(
        LlmDetectionReview.model_validate(
            {
                **item,
                "model": model,
                "prompt_version": prompt_version,
            }
        )
        for item in raw_reviews
        if isinstance(item, dict)
    )
    if any(item.finding_id not in allowed for item in reviews):
        raise ValueError("review references an unknown Finding")
    reviewed_ids = [item.finding_id for item in reviews]
    if len(reviewed_ids) != len(set(reviewed_ids)):
        raise ValueError("review response duplicates a Finding")
    if set(reviewed_ids) != set(allowed):
        raise ValueError("review response must cover every requested subject")
    if any(
        not set((*item.supporting_evidence_refs, *item.contradicting_evidence_refs)).issubset(
            allowed[item.finding_id]
        )
        for item in reviews
    ):
        raise ValueError("review references evidence outside its request")
    input_by_id = {item.finding_id: item for item in inputs}
    assessment_required = {
        item.finding_id
        for item in inputs
        if item.subject_kind in {"SKILL_INTENT", "MCP_INTENT", "MCP_SERVER_INTENT"}
        or item.evidence_tier == "CANDIDATE"
    }
    if any(
        item.finding_id in assessment_required and item.supply_chain_assessment is None
        for item in reviews
    ):
        raise ValueError("semantic review subject requires supply_chain_assessment")
    reviews = tuple(
        item.model_copy(
            update={
                "verdict": LlmReviewVerdict.INCONCLUSIVE,
                "reason": (
                    f"{item.reason} DENIED was normalized to INCONCLUSIVE because no "
                    "scanner-verifiable counter-evidence reference was supplied."
                ),
            }
        )
        if supply_chain_context is not None
        and supply_chain_context.target_type == "mcp_source"
        and item.verdict is LlmReviewVerdict.DENIED
        and (
            not item.contradicting_evidence_refs
            or not (
                input_by_id[item.finding_id].counter_evidence
                or input_by_id[item.finding_id].controls
            )
        )
        else item
        for item in reviews
    )
    if supply_chain_context is not None:
        dependency_coordinates = {item.coordinate for item in supply_chain_context.dependencies}
        node_ids = {item.node_id for item in supply_chain_context.supply_chain_nodes}
        edges = {item.edge_id: item for item in supply_chain_context.supply_chain_edges}
        normalized_reviews: list[LlmDetectionReview] = []
        for review in reviews:
            assessment = review.supply_chain_assessment
            if assessment is None:
                normalized_reviews.append(review)
                continue
            dependency_roles = tuple(
                item
                for item in assessment.dependency_roles
                if item.coordinate in dependency_coordinates
            )
            allowed_categories = (
                {
                    "MCP01",
                    "MCP02",
                    "MCP03",
                    "MCP04",
                    "MCP05",
                    "MCP06",
                    "MCP07",
                    "MCP08",
                    "MCP09",
                    "MCP10",
                }
                if supply_chain_context.target_type == "mcp_source"
                else {"T03", "T04", "T07", "T08"}
            )
            risk_categories = tuple(
                item for item in assessment.risk_categories if item in allowed_categories
            )
            chain_nodes = assessment.attack_chain_node_ids
            chain_edges = assessment.attack_chain_edge_ids
            valid_chain = bool(
                not chain_nodes
                and not chain_edges
                or set(chain_nodes).issubset(node_ids)
                and set(chain_edges).issubset(edges)
                and len(chain_nodes) >= 2
                and len(chain_edges) == len(chain_nodes) - 1
                and all(
                    edges[edge_id].source_node_id == chain_nodes[index]
                    and edges[edge_id].destination_node_id == chain_nodes[index + 1]
                    for index, edge_id in enumerate(chain_edges)
                )
            )
            if chain_nodes or chain_edges:
                if not valid_chain:
                    chain_nodes = ()
                    chain_edges = ()
            subject = input_by_id[review.finding_id]
            reachability = assessment.reachability
            if (
                reachability is SupplyChainReachability.STATIC_REACHABLE
                and not subject.execution_proven
            ):
                reachability = SupplyChainReachability.POTENTIAL
                chain_nodes = ()
                chain_edges = ()
            verdict = assessment.verdict
            unsupported_malicious = verdict is SupplyChainSemanticVerdict.MALICIOUS and (
                review.verdict is not LlmReviewVerdict.CONFIRMED
                or reachability is not SupplyChainReachability.STATIC_REACHABLE
                or len(chain_nodes) < 2
            )
            if unsupported_malicious:
                verdict = SupplyChainSemanticVerdict.SUSPICIOUS
            normalized_assessment = assessment.model_copy(
                update={
                    "dependency_roles": dependency_roles,
                    "risk_categories": risk_categories,
                    "attack_chain_node_ids": chain_nodes,
                    "attack_chain_edge_ids": chain_edges,
                    "reachability": reachability,
                    "verdict": verdict,
                    "reason": (
                        f"{assessment.reason} Unproven or invalid graph claims were "
                        "conservatively downgraded."
                        if unsupported_malicious or not valid_chain
                        else assessment.reason
                    ),
                }
            )
            normalized_reviews.append(
                review.model_copy(update={"supply_chain_assessment": normalized_assessment})
            )
        reviews = tuple(normalized_reviews)
    elif any(item.supply_chain_assessment is not None for item in reviews):
        raise ValueError("semantic assessment was returned without supply-chain context")
    return reviews


class DetectionReviewService:
    def __init__(
        self,
        *,
        enabled: bool = False,
        data_egress_allowed: bool = False,
        model: str | None = None,
        provider: LlmProvider | None = None,
        timeout_seconds: float = 20.0,
        max_findings_per_batch: int = 8,
        max_prompt_tokens: int = 12_000,
        max_concurrent_batches: int = 1,
    ) -> None:
        self.enabled = enabled
        self.data_egress_allowed = data_egress_allowed
        self.model = model
        self.provider = provider
        self.timeout_seconds = timeout_seconds
        self.max_findings_per_batch = max(1, max_findings_per_batch)
        self.max_prompt_tokens = max(256, max_prompt_tokens)
        self.max_concurrent_batches = max(1, max_concurrent_batches)
        self._cache: dict[str, LlmDetectionReviewBatch] = {}
        self._batch_cache: dict[str, tuple[LlmDetectionReview, ...]] = {}

    def review(
        self,
        findings: tuple[Finding, ...],
        independent_counts: Mapping[str, int],
        instruction_flows: tuple[InstructionFlowContract, ...] = (),
        clusters: tuple[RootCauseCluster, ...] = (),
        supply_chain_context: SupplyChainReviewContext | None = None,
        include_candidate_findings: bool = False,
        progress_callback: Callable[[str, Mapping[str, object]], None] | None = None,
        review_domain: str | None = None,
        additional_inputs: tuple[ReviewFindingInput, ...] = (),
    ) -> LlmDetectionReviewBatch:
        def emit_progress(event: str, **details: object) -> None:
            if progress_callback is None:
                return
            try:
                progress_callback(event, details)
            except Exception:
                # Progress reporting is observational and must never change a verdict.
                return

        if review_domain not in {None, "skill", "mcp"}:
            raise ValueError("review_domain must be 'skill', 'mcp', or None")
        is_mcp_review = review_domain == "mcp" or bool(
            supply_chain_context is not None
            and supply_chain_context.target_type == "mcp_source"
        )
        prompt_version = (
            MCP_REVIEW_PROMPT_VERSION
            if is_mcp_review
            else SKILL_REVIEW_PROMPT_VERSION
        )
        system_prompt = (
            MCP_REVIEW_SYSTEM_PROMPT
            if is_mcp_review
            else SKILL_REVIEW_SYSTEM_PROMPT
        )

        if not self.enabled:
            emit_progress("review_skipped", status=LlmReviewStatus.DISABLED.value)
            return self._inactive(LlmReviewStatus.DISABLED, prompt_version)
        if not (self.data_egress_allowed and self.model and self.provider):
            emit_progress("review_skipped", status=LlmReviewStatus.NOT_CONFIGURED.value)
            return self._inactive(LlmReviewStatus.NOT_CONFIGURED, prompt_version)
        finding_inputs = tuple(
            ReviewFindingInput(
                finding_id=item.finding_id,
                subject_kind="FINDING",
                severity=item.severity.name,
                rule_id=item.rule_id,
                root_cause=item.root_cause,
                evidence_refs=tuple(evidence.evidence_id for evidence in item.evidence),
                redacted_evidence=tuple(
                    redact_llm_text(evidence.normalized_excerpt[:500]) for evidence in item.evidence
                ),
                path_kind=("CODE_DATA_FLOW" if item.taint_path else None),
                proof_level=item.verification,
                reachability=item.reachable,
                analysis_status=item.analysis_completeness,
                independent_engine_count=independent_counts.get(item.finding_id, 1),
                segment_roles=tuple(
                    sorted(
                        {
                            str(evidence.normalized_payload.get("segment_role"))
                            for evidence in item.evidence
                            if evidence.normalized_payload.get("segment_role")
                        }
                    )
                ),
                execution_proven=bool(
                    item.taint_path and item.taint_path.execution_proof.value == "STATIC_REACHABLE"
                ),
                evidence_tier=item.evidence_tier.name,
                complete_attack_chain=item.complete_attack_chain,
                affected_asset=item.affected_asset,
                external_target=item.external_target,
                impact=item.impact,
                source_symbols=_finding_source_symbols(item)[:32],
                attack_path=_finding_attack_path(item)[:64],
                controls=_finding_controls(item)[:32],
                counter_evidence=_finding_counter_evidence(item)[:32],
            )
            for item in sorted(findings, key=lambda finding: finding.finding_id)
            if item.evidence_tier is EvidenceTier.FORMAL
            or include_candidate_findings and item.evidence_tier is EvidenceTier.CANDIDATE
        )
        if clusters:
            individual_candidates = tuple(
                item
                for item in finding_inputs
                if item.finding_id in {
                    finding.finding_id
                    for finding in findings
                    if finding.evidence_tier is EvidenceTier.CANDIDATE
                }
            )
            finding_by_id = {item.finding_id: item for item in findings}
            grouped_inputs: list[ReviewFindingInput] = []
            severity_rank = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
            for cluster in sorted(clusters, key=lambda item: item.cluster_id):
                members = tuple(
                    finding_by_id[finding_id]
                    for finding_id in cluster.member_finding_ids
                    if finding_id in finding_by_id
                    and finding_by_id[finding_id].evidence_tier is EvidenceTier.FORMAL
                )
                if not members:
                    continue
                severity = max(
                    (item.severity.name for item in members),
                    key=lambda value: severity_rank[value],
                )
                refs = tuple(
                    sorted(
                        {evidence.evidence_id for member in members for evidence in member.evidence}
                    )
                )
                excerpts = tuple(
                    dict.fromkeys(
                        redact_llm_text(evidence.normalized_excerpt[:500])
                        for member in members
                        for evidence in member.evidence
                    )
                )[:8]
                grouped_inputs.append(
                    ReviewFindingInput(
                        finding_id=cluster.cluster_id,
                        subject_kind="ROOT_CAUSE_CLUSTER",
                        member_finding_ids=tuple(item.finding_id for item in members),
                        severity=severity,
                        rule_id="ROOT_CAUSE_CLUSTER",
                        root_cause=cluster.cluster_key.root_cause,
                        evidence_refs=refs,
                        redacted_evidence=excerpts,
                        path_kind=(
                            "CODE_DATA_FLOW"
                            if any(item.taint_path is not None for item in members)
                            else None
                        ),
                        proof_level=max(
                            (str(item.verification) for item in members),
                            default=None,
                        ),
                        reachability=(
                            "REACHABLE"
                            if any(str(item.reachable) == "REACHABLE" for item in members)
                            else "UNKNOWN"
                        ),
                        analysis_status=(
                            "COMPLETE"
                            if all(
                                str(item.analysis_completeness) == "complete" for item in members
                            )
                            else "PARTIAL"
                        ),
                        independent_engine_count=cluster.independent_engine_count,
                        execution_proven=any(
                            item.taint_path is not None
                            and item.taint_path.execution_proof.value == "STATIC_REACHABLE"
                            for item in members
                        ),
                        evidence_tier="FORMAL",
                        complete_attack_chain=any(
                            item.complete_attack_chain for item in members
                        ),
                        affected_asset=", ".join(
                            sorted({item.affected_asset for item in members})
                        )[:2_000],
                        external_target=next(
                            (item.external_target for item in members if item.external_target),
                            None,
                        ),
                        impact="; ".join(
                            dict.fromkeys(item.impact for item in members)
                        )[:2_000],
                        source_symbols=tuple(
                            dict.fromkeys(
                                symbol
                                for item in members
                                for symbol in _finding_source_symbols(item)
                            )
                        )[:32],
                        attack_path=next(
                            (
                                _finding_attack_path(item)
                                for item in members
                                if item.complete_attack_chain
                            ),
                            (),
                        ),
                        controls=tuple(
                            dict.fromkeys(
                                control
                                for item in members
                                for control in _finding_controls(item)
                            )
                        )[:32],
                        counter_evidence=tuple(
                            dict.fromkeys(
                                evidence
                                for item in members
                                for evidence in _finding_counter_evidence(item)
                            )
                        )[:32],
                    )
                )
            finding_inputs = (*tuple(grouped_inputs), *individual_candidates)
        flow_inputs = tuple(
            ReviewFindingInput(
                finding_id=item.flow_id,
                subject_kind="INSTRUCTION_FLOW",
                severity=("HIGH" if not item.missing_required_roles else "MEDIUM"),
                rule_id=f"S-SEMANTIC-{item.flow_spec_id}-001",
                root_cause=(
                    "semantic_instruction_flow"
                    if not item.missing_required_roles
                    else "incomplete_semantic_instruction_flow"
                ),
                evidence_refs=tuple(span.span_id for span in item.evidence_spans),
                redacted_evidence=tuple(
                    redact_llm_text(span.excerpt[:500]) for span in item.evidence_spans
                ),
                path_kind=item.path_kind,
                proof_level=item.proof_level,
                reachability=item.reachability,
                analysis_status=item.analysis_status,
                independent_engine_count=1,
                segment_roles=tuple(sorted({span.segment_role for span in item.evidence_spans})),
                execution_proven=item.execution_proof.value
                in {"STATIC_REACHABLE", "DYNAMIC_CONFIRMED"},
                evidence_tier="ATTENTION",
                complete_attack_chain=not item.missing_required_roles,
                attack_path=tuple(
                    f"{span.segment_role}:{span.relative_path}:{span.start_line}"
                    for span in item.evidence_spans
                ),
            )
            for item in sorted(instruction_flows, key=lambda flow: flow.flow_id)
        )
        package_input = (
            (
                ReviewFindingInput(
                    finding_id=(
                        f"mcp_intent_{supply_chain_context.target_hash[:24]}"
                        if supply_chain_context.target_type == "mcp_source"
                        else f"skill_intent_{supply_chain_context.target_hash[:24]}"
                    ),
                    subject_kind=(
                        "MCP_INTENT"
                        if supply_chain_context.target_type == "mcp_source"
                        else "SKILL_INTENT"
                    ),
                    severity="HIGH",
                    rule_id=(
                        "M-LLM-MCP-INTENT-REVIEW-001"
                        if supply_chain_context.target_type == "mcp_source"
                        else "S-LLM-SKILL-INTENT-REVIEW-001"
                    ),
                    root_cause=(
                        "mcp_intent_behavior_alignment_review"
                        if supply_chain_context.target_type == "mcp_source"
                        else "skill_intent_behavior_alignment_review"
                    ),
                    evidence_refs=(
                        f"{supply_chain_context.target_type}_context:"
                        f"{supply_chain_context.target_hash}",
                    ),
                    redacted_evidence=(
                        "\n".join(
                            (
                                f"name: {supply_chain_context.skill_name}",
                                f"description: {supply_chain_context.skill_description}",
                                *supply_chain_context.skill_instructions,
                            )
                        )[:4_000],
                    ),
                    path_kind=None,
                    proof_level=None,
                    reachability="UNKNOWN",
                    analysis_status="COMPLETE",
                    independent_engine_count=1,
                    segment_roles=(
                        "MCP_INTENT"
                        if supply_chain_context.target_type == "mcp_source"
                        else "SKILL_INTENT",
                    ),
                    execution_proven=any(item.execution_proven for item in finding_inputs),
                    evidence_tier="ATTENTION",
                ),
            )
            if supply_chain_context is not None
            else ()
        )
        inputs, duplicate_subject_ids = _normalize_subject_ids(
            (*package_input, *additional_inputs, *finding_inputs, *flow_inputs)
        )
        if not inputs:
            emit_progress(
                "review_completed",
                status=LlmReviewStatus.COMPLETED.value,
                eligible_subjects=0,
                reviewed_subjects=0,
                call_count=0,
            )
            return LlmDetectionReviewBatch(
                status=LlmReviewStatus.COMPLETED,
                reviews=(),
                model=self.model,
                prompt_version=prompt_version,
                latency_ms=0.0,
                call_count=0,
                eligible_subject_count=0,
                reviewed_subject_count=0,
                coverage_ratio=1.0,
                audit={"purpose": LlmPurpose.DETECTION_REVIEW, "batch_count": 0},
            )
        # Probe the provider with one subject before scheduling the full workload.  A
        # dead or incompatible endpoint must not multiply its timeout across every
        # static-review batch.
        context_tokens = (
            max(1, len(supply_chain_context.model_dump_json()) // 4)
            if supply_chain_context is not None
            else 0
        )
        batches = (
            (inputs[0],),
            *_review_batches(
                inputs[1:],
                max_items=self.max_findings_per_batch,
                max_prompt_tokens=max(256, self.max_prompt_tokens - context_tokens),
            ),
        )
        emit_progress(
            "review_planned",
            review_domain="mcp" if is_mcp_review else "skill",
            prompt_version=prompt_version,
            eligible_subjects=len(inputs),
            batch_count=len(batches),
            timeout_seconds=self.timeout_seconds,
        )
        request_payload = {
            "schema_version": "1.6.0",
            "prompt_version": prompt_version,
            "supply_chain_context_hash": (
                canonical_sha256(supply_chain_context.model_dump(mode="json"))
                if supply_chain_context is not None
                else None
            ),
            "batch_hashes": [
                canonical_sha256([item.model_dump(mode="json") for item in batch])
                for batch in batches
            ],
        }
        request_hash = canonical_sha256(
            {"model": self.model, "prompt": prompt_version, "payload": request_payload}
        )
        if request_hash in self._cache:
            cached_review = self._cache[request_hash]
            emit_progress(
                "review_cache_hit",
                status=cached_review.status.value,
                eligible_subjects=cached_review.eligible_subject_count,
                reviewed_subjects=cached_review.reviewed_subject_count,
            )
            return self._cache[request_hash]
        started = time.perf_counter()
        subject_reviews: dict[str, LlmDetectionReview] = {}
        failures: list[str] = []
        call_count = 0
        cache_hits = 0
        split_count = 0
        attempted_batch_count = 0
        output_hashes: list[str] = []
        failed_subject_ids: set[str] = set()
        state_lock = Lock()

        def review_batch(
            input_batch: tuple[ReviewFindingInput, ...],
            *,
            split_depth: int,
            batch_number: int,
        ) -> bool:
            """Review one bounded batch and recursively isolate malformed subjects.

            Splitting is bounded to avoid multiplying provider failures indefinitely while
            preventing one invalid response from suppressing unrelated review subjects.
            """

            nonlocal call_count, cache_hits, split_count, attempted_batch_count
            payload = {
                "schema_version": "1.6.0",
                "prompt_version": prompt_version,
                "findings": [item.model_dump(mode="json") for item in input_batch],
            }
            if supply_chain_context is not None:
                payload["supply_chain_context"] = supply_chain_context.model_dump(mode="json")
            batch_hash = canonical_sha256(
                {"model": self.model, "prompt": prompt_version, "payload": payload}
            )
            cached = self._batch_cache.get(batch_hash)
            if cached is not None:
                with state_lock:
                    cache_hits += 1
                    subject_reviews.update((item.finding_id, item) for item in cached)
                    output_hashes.append(
                        canonical_sha256([item.model_dump(mode="json") for item in cached])
                    )
                emit_progress(
                    "batch_cache_hit",
                    batch_number=batch_number,
                    batch_count=len(batches),
                    subject_count=len(input_batch),
                    reviewed_subjects=len(subject_reviews),
                )
                return True
            try:
                with state_lock:
                    call_count += 1
                    attempted_batch_count += 1
                    attempt = attempted_batch_count
                emit_progress(
                    "batch_started",
                    batch_number=batch_number,
                    batch_count=len(batches),
                    attempt=attempt,
                    subject_count=len(input_batch),
                    split_depth=split_depth,
                )
                raw = self.provider.complete_json(
                    purpose=LlmPurpose.DETECTION_REVIEW,
                    model=self.model,
                    system_prompt=system_prompt,
                    payload=payload,
                    timeout_seconds=self.timeout_seconds,
                )
                parsed = _validate_review_response(
                    raw,
                    input_batch,
                    self.model,
                    supply_chain_context,
                    prompt_version,
                )
                self._batch_cache[batch_hash] = parsed
                with state_lock:
                    subject_reviews.update((item.finding_id, item) for item in parsed)
                    output_hashes.append(canonical_sha256(raw))
                emit_progress(
                    "batch_completed",
                    batch_number=batch_number,
                    batch_count=len(batches),
                    attempt=attempted_batch_count,
                    subject_count=len(input_batch),
                    reviewed_subjects=len(subject_reviews),
                )
                return True
            except Exception as error:
                reason = classify_llm_error(error)
                emit_progress(
                    "batch_failed",
                    batch_number=batch_number,
                    batch_count=len(batches),
                    attempt=attempted_batch_count,
                    subject_count=len(input_batch),
                    reason=reason,
                    subject_ids=",".join(item.finding_id for item in input_batch),
                    will_split=split_depth < 3 and len(input_batch) > 1,
                )
                if (
                    split_depth < 3
                    and len(input_batch) > 1
                    and reason
                    in {
                        "UPSTREAM_TIMEOUT",
                        "INVALID_SCHEMA",
                    }
                ):
                    with state_lock:
                        split_count += 1
                    midpoint = len(input_batch) // 2
                    left_ok = review_batch(
                        input_batch[:midpoint],
                        split_depth=split_depth + 1,
                        batch_number=batch_number,
                    )
                    right_ok = review_batch(
                        input_batch[midpoint:],
                        split_depth=split_depth + 1,
                        batch_number=batch_number,
                    )
                    return left_ok or right_ok
                with state_lock:
                    failures.append(reason)
                    failed_subject_ids.update(item.finding_id for item in input_batch)
                return False

        provider_unavailable = False
        # Keep the first one-subject probe sequential so a dead endpoint does not
        # fan out into a timeout storm. Once it succeeds, independent review batches
        # can run concurrently; recursive splitting remains local to each batch.
        probe_succeeded = review_batch(batches[0], split_depth=0, batch_number=1)
        if not probe_succeeded:
            provider_unavailable = True
        remaining_batches = batches[1:]
        if not provider_unavailable and remaining_batches:
            max_workers = min(self.max_concurrent_batches, len(remaining_batches))
            if max_workers == 1:
                for batch_index, input_batch in enumerate(remaining_batches, start=2):
                    review_batch(input_batch, split_depth=0, batch_number=batch_index)
            else:
                with ThreadPoolExecutor(
                    max_workers=max_workers,
                    thread_name_prefix="agentguard-llm-review",
                ) as executor:
                    futures = [
                        executor.submit(
                            review_batch,
                            input_batch,
                            split_depth=0,
                            batch_number=batch_index,
                        )
                        for batch_index, input_batch in enumerate(remaining_batches, start=2)
                    ]
                    for future in as_completed(futures):
                        future.result()
            with state_lock:
                fatal_errors = {
                    "AUTH_FAILED",
                    "MODEL_OR_ENDPOINT_NOT_FOUND",
                    "INVALID_REQUEST",
                    "UPSTREAM_UNAVAILABLE",
                    "RATE_LIMITED",
                }
                provider_unavailable = bool(fatal_errors.intersection(failures)) or (
                    not subject_reviews and len(failures) >= 2
                )
        expanded_reviews: dict[str, LlmDetectionReview] = {}
        input_by_id = {item.finding_id: item for item in inputs}
        for subject_id, review in subject_reviews.items():
            subject = input_by_id[subject_id]
            member_ids = subject.member_finding_ids or (subject_id,)
            for member_id in member_ids:
                expanded_reviews[member_id] = review.model_copy(update={"finding_id": member_id})
        ordered_reviews = tuple(expanded_reviews[key] for key in sorted(expanded_reviews))
        reviewed_subject_count = len(subject_reviews)
        failed_subject_count = len(failed_subject_ids)
        skipped_subject_count = len(inputs) - reviewed_subject_count - failed_subject_count
        if reviewed_subject_count == len(inputs) and not failures:
            status = LlmReviewStatus.COMPLETED
        elif ordered_reviews:
            status = LlmReviewStatus.PARTIAL
        else:
            status = LlmReviewStatus.FAILED
        batch = LlmDetectionReviewBatch(
            status=status,
            reviews=ordered_reviews,
            model=self.model,
            prompt_version=prompt_version,
            latency_ms=(time.perf_counter() - started) * 1000,
            request_hash=request_hash,
            output_hash=canonical_sha256(output_hashes) if output_hashes else None,
            call_count=call_count,
            eligible_subject_count=len(inputs),
            reviewed_subject_count=reviewed_subject_count,
            failed_subject_count=failed_subject_count,
            skipped_subject_count=skipped_subject_count,
            coverage_ratio=(reviewed_subject_count / len(inputs)),
            degraded=status is not LlmReviewStatus.COMPLETED,
            degradation_reason=(
                ",".join(sorted(set(failures))) or "not every review subject was reviewed"
                if status is not LlmReviewStatus.COMPLETED
                else None
            ),
            audit={
                "purpose": LlmPurpose.DETECTION_REVIEW,
                "review_domain": "mcp" if is_mcp_review else "skill",
                "batch_count": len(batches),
                "attempted_batch_count": attempted_batch_count,
                "split_count": split_count,
                "circuit_breaker_opened": provider_unavailable,
                "cache_hits": cache_hits,
                "failed_batches": len(failures),
                "eligible_clusters": sum(
                    item.subject_kind == "ROOT_CAUSE_CLUSTER" for item in inputs
                ),
                "eligible_instruction_flows": sum(
                    item.subject_kind == "INSTRUCTION_FLOW" for item in inputs
                ),
                "supply_chain_context": supply_chain_context is not None,
                "supply_chain_graph_truncated": bool(
                    supply_chain_context and supply_chain_context.graph_truncated
                ),
                "duplicate_subject_ids": list(duplicate_subject_ids),
                "reviewed_subjects": reviewed_subject_count,
                "failed_subjects": failed_subject_count,
                "failed_subject_ids": sorted(failed_subject_ids),
                "skipped_subjects": skipped_subject_count,
                "coverage_ratio": reviewed_subject_count / len(inputs),
            },
        )
        emit_progress(
            "review_completed",
            status=status.value,
            eligible_subjects=len(inputs),
            reviewed_subjects=reviewed_subject_count,
            failed_subjects=failed_subject_count,
            skipped_subjects=skipped_subject_count,
            call_count=call_count,
            coverage_ratio=reviewed_subject_count / len(inputs),
        )
        self._cache[request_hash] = batch
        return batch

    @staticmethod
    def to_gate_reviews(
        batch: LlmDetectionReviewBatch,
        finding_ids: frozenset[str] | None = None,
    ) -> tuple[LlmReview, ...]:
        verdicts = {
            LlmReviewVerdict.CONFIRMED: LlmVerdict.CONFIRMED,
            LlmReviewVerdict.DENIED: LlmVerdict.DENIED,
            LlmReviewVerdict.INCONCLUSIVE: LlmVerdict.INCONCLUSIVE,
            LlmReviewVerdict.UNAVAILABLE: LlmVerdict.UNAVAILABLE,
        }
        return tuple(
            LlmReview(
                finding_id=item.finding_id,
                verdict=verdicts[item.verdict],
                probability=(
                    item.probability
                    if item.verdict
                    in {
                        LlmReviewVerdict.CONFIRMED,
                        LlmReviewVerdict.DENIED,
                        LlmReviewVerdict.INCONCLUSIVE,
                    }
                    else 0.0
                ),
                model=item.model,
                reason=item.reason,
            )
            for item in batch.reviews
            if finding_ids is None or item.finding_id in finding_ids
        )

    @staticmethod
    def mcp_semantic_escalation_reason_codes(
        batch: LlmDetectionReviewBatch,
        candidate_finding_ids: frozenset[str],
        *,
        include_package_intent: bool = True,
        server_intent_ids: frozenset[str] = frozenset(),
    ) -> tuple[str, ...]:
        """Return bounded semantic reasons that may require review, never a score or Hard Block."""

        reasons: list[str] = []
        for review in batch.reviews:
            assessment = review.supply_chain_assessment
            if assessment is None or review.verdict is not LlmReviewVerdict.CONFIRMED:
                continue
            if (
                include_package_intent
                and review.finding_id.startswith("mcp_intent_")
                and review.probability >= 0.80
                and assessment.verdict is SupplyChainSemanticVerdict.MALICIOUS
            ):
                reasons.append("LLM_MCP_INTENT_MALICIOUS_REQUIRES_REVIEW")
                continue
            if (
                review.finding_id in server_intent_ids
                and review.probability >= 0.80
                and (
                    assessment.verdict is SupplyChainSemanticVerdict.MALICIOUS
                    or assessment.verdict is SupplyChainSemanticVerdict.SUSPICIOUS
                    and assessment.intent_deviation is SupplyChainIntentDeviation.HIGH
                    and bool(assessment.risk_categories)
                )
            ):
                reasons.append(f"LLM_MCP_SERVER_SEMANTIC_RISK:{review.finding_id}")
                continue
            if review.finding_id not in candidate_finding_ids or review.probability < 0.75:
                continue
            supported_semantic_risk = (
                assessment.verdict is SupplyChainSemanticVerdict.MALICIOUS
                or assessment.verdict is SupplyChainSemanticVerdict.SUSPICIOUS
                and assessment.intent_deviation is SupplyChainIntentDeviation.HIGH
                and bool(assessment.risk_categories)
            )
            if supported_semantic_risk:
                reasons.append(f"LLM_CONFIRMED_CANDIDATE:{review.finding_id}")
        return tuple(dict.fromkeys(reasons))

    @staticmethod
    def resolve_intent_disposition(
        batch: LlmDetectionReviewBatch,
        fallback: IntentDisposition,
    ) -> IntentDisposition:
        """Use only the package-level semantic subject to refine global intent."""

        package_review = next(
            (
                item
                for item in batch.reviews
                if item.finding_id.startswith(("skill_intent_", "mcp_intent_"))
                and item.supply_chain_assessment is not None
            ),
            None,
        )
        if package_review is not None and package_review.finding_id.startswith("skill_intent_"):
            # Skill package-level semantic review is advisory.  Only scanner-owned
            # Findings and instruction flows may affect the Skill Gate decision.
            return fallback
        if package_review is None or package_review.verdict not in {
            LlmReviewVerdict.CONFIRMED,
            LlmReviewVerdict.INCONCLUSIVE,
        }:
            return fallback
        assessment = package_review.supply_chain_assessment
        if assessment is None:
            return fallback
        if assessment.verdict is SupplyChainSemanticVerdict.MALICIOUS:
            return IntentDisposition.CONFIRMED_RISK
        if assessment.verdict is SupplyChainSemanticVerdict.SUSPICIOUS:
            if fallback is IntentDisposition.CONFIRMED_RISK:
                return fallback
            return IntentDisposition.SUSPICIOUS
        if assessment.verdict is SupplyChainSemanticVerdict.CONSISTENT:
            if fallback in {IntentDisposition.UNKNOWN, IntentDisposition.NO_RELEVANT_RISK_DETECTED}:
                return IntentDisposition.NO_RELEVANT_RISK_DETECTED
        return fallback

    @staticmethod
    def _inactive(
        status: LlmReviewStatus,
        prompt_version: str = SKILL_REVIEW_PROMPT_VERSION,
    ) -> LlmDetectionReviewBatch:
        return LlmDetectionReviewBatch(
            status=status,
            reviews=(),
            prompt_version=prompt_version,
            latency_ms=0.0,
            call_count=0,
        )
