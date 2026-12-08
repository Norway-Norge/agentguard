"""Deterministic promotion from engine output to decision-grade evidence."""

from __future__ import annotations

from dataclasses import dataclass

from agentshield.agentguard.contracts.v1 import FindingVerification, ReachabilityStatus, SourceTrust
from agentshield.agentguard.security_pipeline.common.enums import TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.artifacts import AttentionHint, EvidenceFact
from agentshield.agentguard.security_pipeline.evidence.enums import (
    AnalysisCompleteness,
    AnalyzerEngine,
    EvidenceTier,
    OracleStatus,
)
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RawAnalyzerFinding
from agentshield.agentguard.security_pipeline.evidence.proof import (
    CounterEvidence,
    ProofAssessment,
    ProofDimension,
    ProofFact,
)
from agentshield.agentguard.security_pipeline.rules.staged import (
    RuleAuthority,
    StagedRulePolicy,
    StagedRuleRegistry,
    built_in_staged_registry,
)

_NON_PRODUCTION_ROLES = {"test", "example", "documentation"}


@dataclass(frozen=True, slots=True)
class PromotionResult:
    finding: Finding
    assessment: ProofAssessment
    attention_hint: AttentionHint | None
    evidence_fact: EvidenceFact | None


class FindingPromotionService:
    """The only static component allowed to promote MCP evidence to FORMAL."""

    def __init__(self, registry: StagedRuleRegistry | None = None) -> None:
        self.registry = registry or built_in_staged_registry()

    def evaluate(self, raw: RawAnalyzerFinding, finding: Finding) -> PromotionResult:
        policy = self.registry.policy_for(raw.rule_id)
        facts = self._facts(raw, finding)
        counter_evidence = self._counter_evidence(raw, finding)
        tier, reason = self._tier(policy, raw, facts, counter_evidence)
        assessment = ProofAssessment(
            rule_id=raw.rule_id,
            required_dimensions=policy.proof_contract.required,
            any_of_dimensions=policy.proof_contract.any_of,
            satisfied_dimensions=tuple(sorted(facts, key=lambda item: item.value)),
            missing_dimensions=tuple(
                item for item in policy.proof_contract.required if item not in facts
            ),
            supporting_facts=tuple(
                facts[item] for item in sorted(facts, key=lambda value: value.value)
            ),
            counter_evidence=counter_evidence,
            analysis_complete=(raw.analysis_completeness is AnalysisCompleteness.COMPLETE),
            resulting_tier=tier,
            promotion_reason=reason,
            dynamic_validation_recommended=(
                policy.dynamic_validation_recommended and tier is not EvidenceTier.FORMAL
            ),
        )
        promoted = finding.model_copy(
            update={
                "evidence_tier": tier,
                "active": tier is EvidenceTier.FORMAL,
                # Public MCP Finding status is deliberately binary.  EvidenceTier
                # retains the internal attention/candidate/formal distinction,
                # while verification tells callers only whether the static proof
                # contract reached a decision-grade conclusion.
                "verification": (
                    FindingVerification.CONFIRMED
                    if tier is EvidenceTier.FORMAL
                    else FindingVerification.NOT_CONFIRMED
                ),
                "proof_assessment": assessment,
            }
        )
        refs = tuple(item.evidence_id for item in finding.evidence)
        hint = None
        if tier is EvidenceTier.ATTENTION:
            raw_signals = raw.raw_payload.get("signals")
            signals = (
                tuple(str(item) for item in raw_signals)
                if isinstance(raw_signals, list) and raw_signals
                else (raw.root_cause,)
            )
            hint = AttentionHint.create(
                target_hash=raw.target_hash,
                rule_id=raw.rule_id,
                engine=raw.engine,
                location=finding.location,
                matched_signals=signals,
                scope=str(raw.raw_payload.get("file_role") or "unknown"),
                requested_checks=policy.requested_checks or ("correlate_evidence",),
                related_object=self._related_object(raw),
                confidence=raw.calibrated_confidence,
            )
        fact = None
        if tier is not EvidenceTier.ATTENTION:
            fact = EvidenceFact.create(
                target_hash=raw.target_hash,
                rule_id=raw.rule_id,
                engine=raw.engine,
                fact_type=policy.stage.value,
                location=finding.location,
                evidence_refs=refs,
                confidence=raw.calibrated_confidence,
                explanation=reason,
            )
        return PromotionResult(
            finding=promoted,
            assessment=assessment,
            attention_hint=hint,
            evidence_fact=fact,
        )

    @staticmethod
    def _tier(
        policy: StagedRulePolicy,
        raw: RawAnalyzerFinding,
        facts: dict[ProofDimension, ProofFact],
        counter_evidence: tuple[CounterEvidence, ...],
    ) -> tuple[EvidenceTier, str]:
        if raw.evidence_tier is EvidenceTier.INFORMATIONAL:
            return EvidenceTier.INFORMATIONAL, "analyzer explicitly emitted contextual information"
        if raw.engine not in policy.allowed_engines:
            return (
                policy.initial_output,
                "the emitting engine is not authorized to use this rule authority",
            )
        if policy.authority is RuleAuthority.HINT:
            return EvidenceTier.ATTENTION, "signal recorded as an attention hint pending proof"
        if policy.authority in {
            RuleAuthority.FACT,
            RuleAuthority.CANDIDATE,
            RuleAuthority.RUNTIME_ENFORCEMENT,
        }:
            return EvidenceTier.CANDIDATE, "rule authority cannot create a formal Finding"
        missing = set(policy.proof_contract.required) - set(facts)
        any_of_missing = bool(policy.proof_contract.any_of) and not set(
            policy.proof_contract.any_of
        ).intersection(facts)
        fatal = any(item.fatal for item in counter_evidence)
        if (
            not missing
            and not any_of_missing
            and not fatal
            and raw.analysis_completeness is AnalysisCompleteness.COMPLETE
        ):
            return EvidenceTier.FORMAL, "all governed proof dimensions are satisfied"
        reason_parts = []
        if missing:
            reason_parts.append("missing " + ", ".join(sorted(item.value for item in missing)))
        if any_of_missing:
            reason_parts.append("none of the alternative proof dimensions are satisfied")
        if fatal:
            reason_parts.append("fatal counter-evidence is present")
        if raw.analysis_completeness is not AnalysisCompleteness.COMPLETE:
            reason_parts.append("analysis is incomplete")
        return EvidenceTier.CANDIDATE, "; ".join(reason_parts) or "proof is insufficient"

    def _facts(
        self,
        raw: RawAnalyzerFinding,
        finding: Finding,
    ) -> dict[ProofDimension, ProofFact]:
        refs = tuple(item.evidence_id for item in finding.evidence)
        facts: dict[ProofDimension, ProofFact] = {}

        def add(dimension: ProofDimension, explanation: str) -> None:
            facts[dimension] = ProofFact(
                dimension=dimension,
                evidence_refs=refs,
                explanation=explanation,
            )

        complete = raw.analysis_completeness is AnalysisCompleteness.COMPLETE
        if complete:
            add(ProofDimension.ANALYSIS_COMPLETE, "engine completed its declared analysis scope")
        role = str(raw.raw_payload.get("file_role") or "")
        if role and role not in _NON_PRODUCTION_ROLES:
            add(ProofDimension.PRODUCTION_SCOPE, f"artifact role is {role}")
        if raw.engine in {
            AnalyzerEngine.AST,
            AnalyzerEngine.TAINT,
            AnalyzerEngine.DYNAMIC,
        }:
            add(ProofDimension.EXECUTABLE_CONTEXT, "evidence originates from executable analysis")
        if self._related_object(raw):
            add(ProofDimension.MCP_OBJECT_BINDING, "evidence is bound to an MCP object")
        if raw.entry_location:
            add(ProofDimension.ENTRYPOINT, "entry location is recorded")
        if raw.reachable is ReachabilityStatus.REACHABLE:
            add(ProofDimension.REACHABILITY, "static reachability is proven")
        if raw.source_trust in {SourceTrust.UNTRUSTED, SourceTrust.MIXED}:
            add(ProofDimension.EXTERNAL_CONTROL, "source trust permits external influence")
        if raw.external_target:
            add(ProofDimension.DESTINATION, "a concrete external destination is recorded")
        if raw.impact:
            add(ProofDimension.IMPACT, "the affected security outcome is recorded")
        if raw.engine in {
            AnalyzerEngine.REGEX,
            AnalyzerEngine.PROTOCOL,
            AnalyzerEngine.SEMANTIC,
        } and (self._related_object(raw) or raw.raw_payload.get("metadata_surface")):
            add(ProofDimension.METADATA_EXPOSURE, "client-visible MCP metadata surface is resolved")
        if raw.raw_payload.get("callability_proven") is True:
            add(ProofDimension.CALLABILITY, "protocol analysis proved runtime callability")
        if raw.raw_payload.get("side_effect_proven") is True:
            add(ProofDimension.SIDE_EFFECT, "handler analysis proved the observed side effect")
        if raw.engine is AnalyzerEngine.SEMANTIC and complete:
            add(ProofDimension.SEMANTIC_INTENT, "semantic engine completed intent analysis")
        if raw.engine is AnalyzerEngine.DEPENDENCY or (
            "dependency" in raw.root_cause
            or "artifact" in raw.root_cause
            or "unpinned" in raw.root_cause
        ):
            add(ProofDimension.DEPENDENCY_IDENTITY, "dependency or artifact identity is recorded")
        if raw.dynamic_evidence is not None:
            add(ProofDimension.RUNTIME_EXECUTION, "the finding contains runtime execution evidence")
            if raw.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED:
                add(ProofDimension.INDEPENDENT_ORACLE, "an independent Oracle confirmed the effect")
        path = raw.taint_path
        if path is not None:
            add(ProofDimension.SOURCE, "taint path records a source endpoint")
            add(ProofDimension.SINK, "taint path records a sink endpoint")
            if path.analysis_complete:
                add(ProofDimension.DATAFLOW, "complete source-to-sink dataflow is recorded")
                add(ProofDimension.GUARD_ANALYSIS, "guard analysis completed for the path")
                add(ProofDimension.SANITIZER_ANALYSIS, "sanitizer analysis completed for the path")
            if any(
                step.kind in {TaintStepKind.GUARD, TaintStepKind.VALIDATOR} for step in path.steps
            ):
                add(ProofDimension.GUARD_ANALYSIS, "the path records guard or validator treatment")
            if any(
                step.kind in {TaintStepKind.SANITIZER, TaintStepKind.DECLASSIFIER}
                for step in path.steps
            ):
                add(
                    ProofDimension.SANITIZER_ANALYSIS,
                    "the path records sanitizer or declassifier treatment",
                )
        explicit = raw.raw_payload.get("proof_dimensions")
        if isinstance(explicit, list):
            for value in explicit:
                try:
                    dimension = ProofDimension(str(value))
                except ValueError:
                    continue
                add(dimension, "analyzer supplied a governed explicit proof dimension")
        return facts

    @staticmethod
    def _counter_evidence(
        raw: RawAnalyzerFinding,
        finding: Finding,
    ) -> tuple[CounterEvidence, ...]:
        refs = tuple(item.evidence_id for item in finding.evidence)
        items: list[CounterEvidence] = []
        role = str(raw.raw_payload.get("file_role") or "")
        if role in _NON_PRODUCTION_ROLES:
            items.append(
                CounterEvidence(
                    code="NON_PRODUCTION_SCOPE",
                    explanation=f"evidence is located in {role} scope",
                    evidence_refs=refs,
                    fatal=True,
                )
            )
        if raw.reachable is ReachabilityStatus.UNREACHABLE:
            items.append(
                CounterEvidence(
                    code="UNREACHABLE_CODE",
                    explanation="control-flow analysis marks the code unreachable",
                    evidence_refs=refs,
                    fatal=True,
                )
            )
        payload = raw.raw_payload.get("counter_evidence")
        if isinstance(payload, list):
            for item in payload:
                if not isinstance(item, dict):
                    continue
                code = str(item.get("code") or "").strip()
                explanation = str(item.get("explanation") or "").strip()
                if code and explanation:
                    items.append(
                        CounterEvidence(
                            code=code,
                            explanation=explanation,
                            evidence_refs=refs,
                            fatal=bool(item.get("fatal")),
                        )
                    )
        return tuple(items)

    @staticmethod
    def _related_object(raw: RawAnalyzerFinding) -> str | None:
        value = raw.raw_location.object_reference
        if value:
            return value
        tool = raw.raw_payload.get("tool_name")
        if isinstance(tool, str) and tool:
            return f"tool:{tool}"
        handler = raw.raw_payload.get("handler_symbol")
        if isinstance(handler, str) and handler:
            return f"handler:{handler}"
        return None


__all__ = ["FindingPromotionService", "PromotionResult"]
