"""Post-decision LLM advice with purpose isolation and controlled actions."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.contracts import InstructionFlowContract, UncertaintyAssessment
from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceTier
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.platform.llm.advice.prompts import (
    ADVICE_PROMPT_VERSION,
    ADVICE_SYSTEM_PROMPT,
)
from agentshield.agentguard.security_pipeline.platform.llm.advice.schemas import (
    AdviceActionType,
    LlmAdviceStatus,
    LlmResolutionAdvice,
    RecommendedAction,
)
from agentshield.agentguard.security_pipeline.platform.llm.base import (
    LlmProvider,
    LlmPurpose,
    classify_llm_error,
)


def _select_advice_findings(
    findings: tuple[Finding, ...],
    *,
    max_findings: int,
    max_prompt_tokens: int,
) -> tuple[Finding, ...]:
    severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    ordered = sorted(
        (item for item in findings if item.evidence_tier is EvidenceTier.FORMAL),
        key=lambda item: (-severity_rank[item.severity.value], item.finding_id),
    )
    selected: list[Finding] = []
    tokens = 0
    for item in ordered:
        estimate = max(
            1,
            len(f"{item.finding_id}{item.root_cause}{item.impact}{''.join(item.mitigations)}") // 4,
        )
        if selected and (len(selected) >= max_findings or tokens + estimate > max_prompt_tokens):
            break
        selected.append(item)
        tokens += estimate
    return tuple(selected)


def _fallback_actions(findings: tuple[Finding, ...]) -> tuple[RecommendedAction, ...]:
    actions: list[RecommendedAction] = []
    for finding in findings[:5]:
        remediation = (
            finding.mitigations[0]
            if finding.mitigations
            else "review the located evidence and add a narrow, verifiable control"
        )
        actions.append(
            RecommendedAction(
                action_type=AdviceActionType.MANUAL_REVIEW,
                title=f"Remediate {finding.root_cause}",
                rationale=remediation,
                evidence_refs=(finding.finding_id,),
                verification=(
                    "rescan the affected server and verify the referenced Finding is absent"
                ),
            )
        )
    return tuple(actions)


def _scope_action(
    action: RecommendedAction,
    *,
    cluster_by_finding: Mapping[str, str],
    finding_owners: Mapping[str, tuple[str, ...]],
    cluster_owners: Mapping[str, tuple[str, ...]],
) -> RecommendedAction:
    cluster_ids = tuple(
        sorted(
            {
                cluster_by_finding[reference]
                for reference in action.evidence_refs
                if reference in cluster_by_finding
            }.union(reference for reference in action.evidence_refs if reference in cluster_owners)
        )
    )
    server_ids = tuple(
        sorted(
            {
                server_id
                for reference in action.evidence_refs
                for server_id in (
                    *finding_owners.get(reference, ()),
                    *cluster_owners.get(reference, ()),
                )
            }
        )
    )
    return action.model_copy(
        update={
            "cluster_ids": cluster_ids,
            "server_ids": server_ids,
        }
    )


def _contains_simplified_chinese(value: str) -> bool:
    return any("\u4e00" <= character <= "\u9fff" for character in value)


class ResolutionAdviceService:
    def __init__(
        self,
        *,
        enabled: bool = False,
        data_egress_allowed: bool = False,
        model: str | None = None,
        provider: LlmProvider | None = None,
        timeout_seconds: float = 20.0,
        max_findings: int = 40,
        max_prompt_tokens: int = 12_000,
    ) -> None:
        self.enabled = enabled
        self.data_egress_allowed = data_egress_allowed
        self.model = model
        self.provider = provider
        self.timeout_seconds = timeout_seconds
        self.max_findings = max(1, max_findings)
        self.max_prompt_tokens = max(256, max_prompt_tokens)
        self._cache: dict[str, LlmResolutionAdvice] = {}

    def generate(
        self,
        *,
        target_hash: str,
        frozen_decision: Any,
        findings: tuple[Finding, ...],
        instruction_flows: tuple[InstructionFlowContract, ...] = (),
        uncertainties: tuple[UncertaintyAssessment, ...] = (),
        clusters: tuple[RootCauseCluster, ...] = (),
        finding_owners: Mapping[str, tuple[str, ...]] | None = None,
    ) -> LlmResolutionAdvice:
        decision_payload = frozen_decision.model_dump(mode="json")
        declared_hash = decision_payload.get("decision_hash")
        decision_hash = (
            str(declared_hash)
            if isinstance(declared_hash, str) and len(declared_hash) == 64
            else canonical_sha256(decision_payload)
        )
        if not self.enabled:
            return self._inactive(target_hash, decision_hash, LlmAdviceStatus.DISABLED)
        if not (self.data_egress_allowed and self.model and self.provider):
            return self._inactive(target_hash, decision_hash, LlmAdviceStatus.NOT_CONFIGURED)
        selected_findings = _select_advice_findings(
            findings,
            max_findings=self.max_findings,
            max_prompt_tokens=self.max_prompt_tokens,
        )
        selected_ids = {item.finding_id for item in selected_findings}
        selected_clusters = tuple(
            cluster for cluster in clusters if selected_ids.intersection(cluster.member_finding_ids)
        )
        cluster_by_finding = {
            finding_id: cluster.cluster_id
            for cluster in selected_clusters
            for finding_id in cluster.member_finding_ids
        }
        owners = finding_owners or {}
        selected_server_ids = tuple(
            sorted(
                {
                    server_id
                    for finding in selected_findings
                    for server_id in owners.get(finding.finding_id, ())
                }
            )
        )
        cluster_owners = {
            cluster.cluster_id: tuple(
                sorted(
                    {
                        server_id
                        for finding_id in cluster.member_finding_ids
                        for server_id in owners.get(finding_id, ())
                    }
                )
            )
            for cluster in selected_clusters
        }
        evidence_refs = {
            *(item.finding_id for item in selected_findings),
            *(item.cluster_id for item in selected_clusters),
            *(item.flow_id for item in instruction_flows),
            *(reason for item in uncertainties for reason in item.reason_codes),
        }
        payload = {
            "schema_version": "1.2.0",
            "decision_hash": decision_hash,
            "decision": {
                key: decision_payload.get(key)
                for key in ("total_score", "risk_level", "recommendation", "hard_block")
            },
            "findings": [
                {
                    "finding_id": item.finding_id,
                    "severity": item.severity,
                    "root_cause": item.root_cause,
                    "impact": item.impact,
                    "mitigations": item.mitigations,
                }
                for item in selected_findings
            ],
            "clusters": [
                {
                    "cluster_id": item.cluster_id,
                    "root_cause": item.cluster_key.root_cause,
                    "member_finding_ids": item.member_finding_ids,
                    "server_ids": sorted(
                        {
                            server_id
                            for finding_id in item.member_finding_ids
                            for server_id in owners.get(finding_id, ())
                        }
                    ),
                }
                for item in selected_clusters
            ],
            "instruction_flows": [
                {
                    "flow_id": item.flow_id,
                    "disposition": item.disposition,
                    "missing_required_roles": item.missing_required_roles,
                }
                for item in instruction_flows
            ],
            "uncertainties": [
                {
                    "assessment_id": item.assessment_id,
                    "reason_codes": item.reason_codes,
                    "unsupported_scope": item.unsupported_scope,
                }
                for item in uncertainties
            ],
            "allowed_evidence_refs": sorted(str(item) for item in evidence_refs),
        }
        request_hash = canonical_sha256(
            {"model": self.model, "prompt": ADVICE_PROMPT_VERSION, "payload": payload}
        )
        if request_hash in self._cache:
            return self._cache[request_hash]
        started = time.perf_counter()
        try:
            raw = self.provider.complete_json(
                purpose=LlmPurpose.RESOLUTION_ADVICE,
                model=self.model,
                system_prompt=ADVICE_SYSTEM_PROMPT,
                payload=payload,
                timeout_seconds=self.timeout_seconds,
            )
            allowed_response_fields = {
                "summary",
                "recommended_actions",
                "review_questions",
                "verification_steps",
                "residual_risks",
                "confidence",
            }
            if set(raw) != allowed_response_fields:
                raise ValueError("advice response contains a forbidden override field")
            raw_actions = raw.get("recommended_actions", [])
            if not isinstance(raw_actions, list):
                raise ValueError("recommended_actions must be an array")
            actions = tuple(
                _scope_action(
                    RecommendedAction.model_validate(item),
                    cluster_by_finding=cluster_by_finding,
                    finding_owners=owners,
                    cluster_owners=cluster_owners,
                )
                for item in raw_actions
                if isinstance(item, dict)
            )
            if any(
                not set(item.evidence_refs).issubset({str(value) for value in evidence_refs})
                for item in actions
            ):
                raise ValueError("advice references evidence outside the frozen snapshot")
            localized_text = [
                str(raw.get("summary", "")),
                *(item.title for item in actions),
                *(item.rationale for item in actions),
                *(item.verification for item in actions),
                *(str(item) for item in raw.get("review_questions", [])),
                *(str(item) for item in raw.get("verification_steps", [])),
                *(str(item) for item in raw.get("residual_risks", [])),
            ]
            if any(item.strip() and not _contains_simplified_chinese(item) for item in localized_text):
                raise ValueError("advice response must be written in Simplified Chinese")
            advice = LlmResolutionAdvice(
                advice_id=stable_id("llm_advice", target_hash, decision_hash, request_hash),
                target_hash=target_hash,
                decision_hash=decision_hash,
                summary=str(raw.get("summary", "")),
                recommended_actions=actions,
                review_questions=tuple(str(item) for item in raw.get("review_questions", [])),
                verification_steps=tuple(str(item) for item in raw.get("verification_steps", [])),
                residual_risks=tuple(str(item) for item in raw.get("residual_risks", [])),
                based_on_finding_ids=tuple(item.finding_id for item in selected_findings),
                based_on_cluster_ids=tuple(item.cluster_id for item in selected_clusters),
                based_on_server_ids=selected_server_ids,
                based_on_flow_ids=tuple(item.flow_id for item in instruction_flows),
                based_on_reason_codes=tuple(
                    sorted({reason for item in uncertainties for reason in item.reason_codes})
                ),
                model=self.model,
                prompt_version=ADVICE_PROMPT_VERSION,
                confidence=float(raw.get("confidence", 0.5)),
                advice_status=LlmAdviceStatus.COMPLETED,
                latency_ms=(time.perf_counter() - started) * 1000,
                request_hash=request_hash,
                output_hash=canonical_sha256(raw),
                call_count=1,
                audit={"purpose": LlmPurpose.RESOLUTION_ADVICE},
            )
            self._cache[request_hash] = advice
            return advice
        except Exception as error:
            error_type = classify_llm_error(error)
            fallback_actions = (
                tuple(
                    _scope_action(
                        action,
                        cluster_by_finding=cluster_by_finding,
                        finding_owners=owners,
                        cluster_owners=cluster_owners,
                    )
                    for action in _fallback_actions(selected_findings)
                )
                if error_type in {"UPSTREAM_TIMEOUT", "UPSTREAM_UNAVAILABLE", "RATE_LIMITED"}
                else ()
            )
            return LlmResolutionAdvice(
                advice_id=stable_id("llm_advice", target_hash, decision_hash, "failed"),
                target_hash=target_hash,
                decision_hash=decision_hash,
                summary=(
                    "LLM advice was unavailable; deterministic rule-based remediation "
                    "is provided without changing the security decision."
                    if fallback_actions
                    else ""
                ),
                recommended_actions=fallback_actions,
                review_questions=(),
                verification_steps=(),
                residual_risks=(),
                based_on_finding_ids=tuple(item.finding_id for item in selected_findings),
                based_on_cluster_ids=tuple(item.cluster_id for item in selected_clusters),
                based_on_server_ids=selected_server_ids,
                based_on_flow_ids=tuple(item.flow_id for item in instruction_flows),
                based_on_reason_codes=tuple(
                    sorted({reason for item in uncertainties for reason in item.reason_codes})
                ),
                model=self.model,
                prompt_version=ADVICE_PROMPT_VERSION,
                confidence=0.0,
                advice_status=LlmAdviceStatus.FAILED,
                latency_ms=(time.perf_counter() - started) * 1000,
                request_hash=request_hash,
                call_count=1,
                audit={
                    "purpose": LlmPurpose.RESOLUTION_ADVICE,
                    "error_type": error_type,
                },
            )

    @staticmethod
    def _inactive(
        target_hash: str, decision_hash: str, status: LlmAdviceStatus
    ) -> LlmResolutionAdvice:
        return LlmResolutionAdvice(
            advice_id=stable_id("llm_advice", target_hash, decision_hash, status),
            target_hash=target_hash,
            decision_hash=decision_hash,
            summary="",
            recommended_actions=(),
            review_questions=(),
            verification_steps=(),
            residual_risks=(),
            based_on_finding_ids=(),
            based_on_flow_ids=(),
            based_on_reason_codes=(),
            prompt_version=ADVICE_PROMPT_VERSION,
            confidence=0.0,
            advice_status=status,
            latency_ms=0.0,
            call_count=0,
        )
