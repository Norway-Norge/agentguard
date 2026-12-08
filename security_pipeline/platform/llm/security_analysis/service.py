"""Bounded, read-only LLM synthesis over scanner-owned evidence."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.evidence.models import Finding
from agentshield.agentguard.security_pipeline.platform.llm.base import (
    LlmProvider,
    LlmPurpose,
    classify_llm_error,
)
from agentshield.agentguard.security_pipeline.platform.llm.redaction import redact_llm_text
from agentshield.agentguard.security_pipeline.platform.llm.review.schemas import LlmDetectionReviewBatch
from agentshield.agentguard.security_pipeline.platform.llm.security_analysis.prompts import (
    SECURITY_ANALYSIS_PROMPT_VERSION,
    SECURITY_ANALYSIS_SYSTEM_PROMPT,
)
from agentshield.agentguard.security_pipeline.platform.llm.security_analysis.schemas import (
    SecurityAnalysisElement,
    SecurityAnalysisStatus,
    SecurityKeyPointsAnalysis,
)

_ELEMENT_FIELDS = ("carrier", "hidden_payload", "disguise", "trigger", "target")


def _safe_text(value: object, limit: int = 1_200) -> str:
    return redact_llm_text(str(value))[:limit]


def _finding_payload(finding: Finding) -> dict[str, object]:
    taint_path = finding.taint_path
    return {
        "finding_id": finding.finding_id,
        "severity": finding.severity.value,
        "evidence_tier": finding.evidence_tier.value,
        "rule_id": finding.rule_id,
        "root_cause": _safe_text(finding.root_cause),
        "impact": _safe_text(finding.impact),
        "location": (
            f"{finding.location.relative_path}:{finding.location.line or 1}"
            if finding.location and finding.location.relative_path
            else None
        ),
        "symbols": [
            {
                "name": _safe_text(item.qualified_name, 240),
                "tool": _safe_text(item.mcp_tool_name, 240) if item.mcp_tool_name else None,
                "path": item.relative_path,
                "line": item.start_line,
            }
            for item in finding.source_symbols[:8]
        ],
        "taint_path": (
            {
                "source": {
                    "type": taint_path.source.endpoint_type,
                    "location": taint_path.source.location,
                },
                "steps": [
                    {
                        "kind": item.kind.value,
                        "location": item.location,
                        "input_state": item.input_state.value,
                        "output_state": item.output_state.value,
                        "proof": item.proof_status.value,
                    }
                    for item in taint_path.steps[:16]
                ],
                "sink": {
                    "type": taint_path.sink.endpoint_type,
                    "location": taint_path.sink.location,
                },
                "complete": taint_path.analysis_complete,
            }
            if taint_path is not None
            else None
        ),
        "mitigations": [_safe_text(item) for item in finding.mitigations[:4]],
    }


class SecurityKeyPointsAnalysisService:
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

    def analyze(
        self,
        *,
        target_hash: str,
        target_type: str,
        findings: tuple[Finding, ...],
        recommendation: str | None = None,
        score: float | None = None,
        review: LlmDetectionReviewBatch | None = None,
    ) -> SecurityKeyPointsAnalysis:
        if not self.enabled:
            return self._inactive(target_hash, target_type, SecurityAnalysisStatus.DISABLED)
        if not (self.data_egress_allowed and self.model and self.provider):
            return self._inactive(target_hash, target_type, SecurityAnalysisStatus.NOT_CONFIGURED)

        severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
        selected = tuple(
            sorted(
                (item for item in findings if item.active),
                key=lambda item: (
                    -severity_rank.get(item.severity.value.casefold(), 0),
                    item.finding_id,
                ),
            )[: self.max_findings]
        )
        selected_ids = {item.finding_id for item in selected}
        payload_findings = [_finding_payload(item) for item in selected]
        payload_reviews: list[dict[str, object]] = []
        if review is not None:
            payload_reviews = [
                {
                    "finding_id": item.finding_id,
                    "reason": _safe_text(item.reason),
                    "risk_categories": (
                        tuple(
                            _safe_text(value, 200)
                            for value in item.supply_chain_assessment.risk_categories
                        )
                        if item.supply_chain_assessment is not None
                        else ()
                    ),
                }
                for item in review.reviews
                if item.finding_id in selected_ids
            ]
        payload: dict[str, Any] = {
            "schema_version": "1.0.0",
            "target_type": target_type,
            "decision_context": {"recommendation": recommendation, "score": score},
            "findings": payload_findings,
            "semantic_reviews": payload_reviews,
            "allowed_evidence_refs": sorted(selected_ids),
        }
        while len(str(payload)) // 4 > self.max_prompt_tokens and payload_findings:
            payload_findings.pop()
            payload["findings"] = payload_findings
            allowed_ids = {str(item["finding_id"]) for item in payload_findings}
            payload["allowed_evidence_refs"] = sorted(allowed_ids)
            payload["semantic_reviews"] = [
                item for item in payload_reviews if item["finding_id"] in allowed_ids
            ]
        request_hash = canonical_sha256(
            {"model": self.model, "prompt": SECURITY_ANALYSIS_PROMPT_VERSION, "payload": payload}
        )
        started = time.perf_counter()
        try:
            raw = self.provider.complete_json(
                purpose=LlmPurpose.SECURITY_ANALYSIS,
                model=self.model,
                system_prompt=SECURITY_ANALYSIS_SYSTEM_PROMPT,
                payload=payload,
                timeout_seconds=self.timeout_seconds,
            )
            expected_fields = {
                "attack_method",
                *_ELEMENT_FIELDS,
                "summary",
                "common_scenarios",
                "evidence_refs",
            }
            if set(raw) != expected_fields:
                raise ValueError("security analysis response has unknown or missing fields")
            allowed_refs = set(payload["allowed_evidence_refs"])
            elements: dict[str, SecurityAnalysisElement] = {}
            for field in _ELEMENT_FIELDS:
                item = raw[field]
                if not isinstance(item, Mapping) or set(item) != {"value", "evidence_refs"}:
                    raise ValueError(f"security analysis field {field} has invalid shape")
                if not isinstance(item["value"], str) or not isinstance(item["evidence_refs"], list):
                    raise ValueError(f"security analysis field {field} has invalid types")
                if any(not isinstance(reference, str) for reference in item["evidence_refs"]):
                    raise ValueError(f"security analysis field {field} has invalid evidence refs")
                element = SecurityAnalysisElement.model_validate(item)
                if not set(element.evidence_refs).issubset(allowed_refs):
                    raise ValueError("security analysis cites an unknown Finding")
                elements[field] = element
            if not isinstance(raw["evidence_refs"], list) or not isinstance(raw["common_scenarios"], list):
                raise ValueError("security analysis evidence and scenario fields must be arrays")
            if any(not isinstance(reference, str) for reference in raw["evidence_refs"]):
                raise ValueError("security analysis has invalid evidence refs")
            if not isinstance(raw["attack_method"], str) or not isinstance(raw["summary"], str):
                raise ValueError("security analysis narrative fields must be strings")
            evidence_refs = tuple(raw["evidence_refs"])
            if not set(evidence_refs).issubset(allowed_refs):
                raise ValueError("security analysis cites an unknown Finding")
            scenarios = raw["common_scenarios"]
            if not isinstance(scenarios, list) or len(scenarios) > 4:
                raise ValueError("common_scenarios must contain at most four entries")
            if any(not isinstance(item, str) for item in scenarios):
                raise ValueError("common_scenarios entries must be strings")
            for element in elements.values():
                is_unconfirmed = any(
                    marker in element.value
                    for marker in ("未能从现有证据确认", "未发现明确恶意行为")
                )
                if allowed_refs and not element.evidence_refs and not is_unconfirmed:
                    raise ValueError("security analysis makes an uncited element claim")
            if allowed_refs and not evidence_refs and "未发现明确恶意行为" not in raw["attack_method"]:
                raise ValueError("security analysis omits citations for detected findings")
            analysis = SecurityKeyPointsAnalysis(
                status=SecurityAnalysisStatus.COMPLETED,
                target_hash=target_hash,
                target_type=target_type,
                attack_method=_safe_text(raw["attack_method"]),
                **elements,
                summary=_safe_text(raw["summary"], 2_400).strip("*").strip(),
                common_scenarios=tuple(_safe_text(item, 400) for item in scenarios),
                evidence_refs=evidence_refs,
                model=self.model,
                prompt_version=SECURITY_ANALYSIS_PROMPT_VERSION,
                latency_ms=(time.perf_counter() - started) * 1000,
                request_hash=request_hash,
                output_hash=canonical_sha256(raw),
                call_count=1,
                audit={
                    "purpose": LlmPurpose.SECURITY_ANALYSIS,
                    "input_finding_count": len(payload_findings),
                    "omitted_finding_count": len(selected) - len(payload_findings),
                },
            )
            return analysis
        except Exception as error:
            return SecurityKeyPointsAnalysis(
                status=SecurityAnalysisStatus.FAILED,
                target_hash=target_hash,
                target_type=target_type,
                model=self.model,
                prompt_version=SECURITY_ANALYSIS_PROMPT_VERSION,
                latency_ms=(time.perf_counter() - started) * 1000,
                request_hash=request_hash,
                call_count=1,
                audit={
                    "purpose": LlmPurpose.SECURITY_ANALYSIS,
                    "error_type": classify_llm_error(error),
                },
            )

    @staticmethod
    def _inactive(
        target_hash: str,
        target_type: str,
        status: SecurityAnalysisStatus,
    ) -> SecurityKeyPointsAnalysis:
        return SecurityKeyPointsAnalysis(
            status=status,
            target_hash=target_hash,
            target_type=target_type,
            prompt_version=SECURITY_ANALYSIS_PROMPT_VERSION,
            latency_ms=0.0,
            call_count=0,
        )
