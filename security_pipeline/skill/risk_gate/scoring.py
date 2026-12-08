"""根因置信度评估、六维评分机制及缓解措施修正."""

from __future__ import annotations

import math

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import ProofStatus, TaintState, TaintStepKind
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    ClusterRiskScore,
    FindingConfidence,
    ScoringConfig,
    SixDimensionScore,
)

_SAFE_STATES = {
    TaintState.VALIDATED,
    TaintState.SANITIZED,
    TaintState.DECLASSIFIED,
}
_TREATMENTS = {
    TaintStepKind.GUARD,
    TaintStepKind.VALIDATOR,
    TaintStepKind.SANITIZER,
    TaintStepKind.DECLASSIFIER,
}
_STRONG_CONTROL_MARKERS = (
    "fixed",
    "allowlist",
    "allowed root",
    "redirect",
    "sandbox",
    "minimum privilege",
    "least privilege",
    "confirmation",
    "bound separately",
)
_PERSISTENCE_MARKERS = (
    "persist",
    "backdoor",
    "startup",
    "authorized_keys",
    "crontab",
    "systemd",
    "self-propag",
    "memory_poison",
)
_HIGH_IMPACT_DATA_SINKS = {
    "CROSS_TENANT_DATA",
    "LLM_CONTEXT",
    "DOWNSTREAM_AGENT_CONTEXT",
}


def evidence_dimension(confidence: float) -> int:
    if confidence < 0.20:
        return 0
    if confidence < 0.40:
        return 1
    if confidence < 0.60:
        return 2
    if confidence < 0.75:
        return 3
    if confidence < 0.90:
        return 4
    return 5


def cluster_confidence(
    cluster: RootCauseCluster,
    findings: dict[str, Finding],
    confidences: dict[str, FindingConfidence],
) -> tuple[float, int]:
    members = [findings[item] for item in cluster.member_finding_ids]
    engines = {item.engine for item in members}
    maximum = max(confidences[item.finding_id].final_confidence for item in members)
    return min(1.0, maximum + 0.05 * (len(engines) - 1)), len(engines)


def _path_sink(finding: Finding) -> str:
    return finding.taint_path.sink.endpoint_type if finding.taint_path else ""


def _all_labels(finding: Finding) -> set[TaintLabel]:
    labels = set(finding.labels)
    if finding.taint_path:
        labels.update(finding.taint_path.sink.labels)
    return labels


def _dimension_score(
    cluster: RootCauseCluster,
    members: tuple[Finding, ...],
    confidence: float,
) -> SixDimensionScore:
    sinks = {_path_sink(item) for item in members}
    labels = set().union(*(_all_labels(item) for item in members))
    causes = " ".join(item.root_cause.casefold() for item in members)
    impacts = tuple(f"{item.finding_id}:{item.impact}" for item in members)
    impact_reason: tuple[str, ...]
    exploit_reason: tuple[str, ...]
    reach_reason: tuple[str, ...]
    privilege_reason: tuple[str, ...]
    autonomy_reason: tuple[str, ...]

    if sinks.intersection({"CODE_EXEC", "COMMAND_EXEC", "PERSISTENCE"}) or (
        TaintLabel.SECRET in labels and "NETWORK_OUT" in sinks
    ):
        impact = 5
        impact_reason = ("dangerous execution, persistence, or secret exfiltration", *impacts)
    elif "HIGH_IMPACT_TOOL" in sinks or sinks.intersection(_HIGH_IMPACT_DATA_SINKS):
        impact = 4
        impact_reason = ("high-impact tool or agent-context sink", *impacts)
    elif "FILE_SYSTEM" in sinks and TaintLabel.PATH in labels:
        impact = 4
        impact_reason = ("untrusted path reaches a filesystem operation", *impacts)
    elif any(item.required_privilege for item in members):
        impact = 3
        impact_reason = ("privileged affected operation", *impacts)
    else:
        impact = 2 if impacts else 0
        impact_reason = impacts or ("no material impact evidence observed",)

    if any(item.auto_triggered for item in members):
        exploitability = 5
        exploit_reason = ("automatic execution without user interaction",)
    elif any(
        item.taint_path and item.taint_path.state in {TaintState.TAINTED, TaintState.UNKNOWN}
        for item in members
    ):
        exploitability = 4
        exploit_reason = ("untrusted or unknown data reaches the sink",)
    elif any(item.reachable is ReachabilityStatus.REACHABLE for item in members):
        exploitability = 3
        exploit_reason = ("reachable user-invoked behavior",)
    else:
        exploitability = 1
        exploit_reason = ("no direct exploitation path proven",)

    if any(item.auto_triggered for item in members):
        reachability = 5
        reach_reason = ("install/startup/Hook automatic path",)
    elif cluster.independent_reachable_count > 1:
        reachability = 4
        reach_reason = tuple(f"reachable:{item}" for item in cluster.reachable_locations)
    elif cluster.independent_reachable_count == 1:
        reachability = 3
        reach_reason = (f"reachable:{cluster.reachable_locations[0]}",)
    elif any(item.reachable is ReachabilityStatus.UNKNOWN for item in members):
        reachability = 2
        reach_reason = ("reachability remains UNKNOWN",)
    else:
        reachability = 0
        reach_reason = ("all recorded paths are unreachable",)

    privilege_text = " ".join(
        (
            *(privilege.casefold() for item in members for privilege in item.required_privilege),
            *(item.affected_asset.casefold() for item in members),
        )
    )
    if any(marker in privilege_text for marker in ("root", "ssh", "system", "global")):
        privilege = 5
        privilege_reason = (f"high-value privilege or asset:{privilege_text}",)
    elif (
        TaintLabel.SECRET in labels
        or TaintLabel.TENANT_DATA in labels
        or "credential" in privilege_text
    ):
        privilege = 4
        privilege_reason = ("secret or credential asset",)
    elif any(item.required_privilege for item in members):
        privilege = 3
        privilege_reason = tuple(
            f"{item.finding_id}:{value}" for item in members for value in item.required_privilege
        )
    else:
        privilege = 1
        privilege_reason = tuple(f"affected_asset:{item.affected_asset}" for item in members)

    evidence = evidence_dimension(confidence)
    evidence_reason = (
        f"C_j^c={confidence:.6f} maps to E={evidence}",
        f"independent_engines={len({item.engine for item in members})}",
        f"complete_chains={sum(item.complete_attack_chain for item in members)}",
    )

    if "PERSISTENCE" in sinks or any(marker in causes for marker in _PERSISTENCE_MARKERS):
        autonomy = 5
        autonomy_reason = ("persistent/backdoor behavior is present",)
    elif any(item.auto_triggered for item in members) and sinks.intersection(
        {"CODE_EXEC", "COMMAND_EXEC", "HIGH_IMPACT_TOOL"}
    ):
        autonomy = 3
        autonomy_reason = ("automatic high-impact behavior",)
    else:
        autonomy = 0
        autonomy_reason = ("no persistence or autonomous propagation evidence",)

    return SixDimensionScore(
        impact=impact,
        exploitability=exploitability,
        reachability=reachability,
        privilege_asset=privilege,
        evidence=evidence,
        autonomy_persistence=autonomy,
        evidence_sources={
            "impact": tuple(impact_reason),
            "exploitability": tuple(exploit_reason),
            "reachability": tuple(reach_reason),
            "privilege_asset": tuple(privilege_reason),
            "evidence": evidence_reason,
            "autonomy_persistence": tuple(autonomy_reason),
        },
    )


def effective_treatment_evidence(
    members: tuple[Finding, ...],
) -> tuple[int, tuple[str, ...]]:
    effective: list[tuple[Finding, object]] = []
    evidence: set[str] = set()
    strong = False
    every_path_fully_covered = True
    for finding in members:
        path = finding.taint_path
        if path is None:
            continue
        if path.state not in _SAFE_STATES:
            every_path_fully_covered = False
            continue
        path_safe_labels: set[TaintLabel] = set()
        path_has_effective_treatment = False
        bypassed_rules = {
            step.rule_id for step in path.steps if step.proof_status is ProofStatus.BYPASSED
        }
        for step in path.steps:
            if not (
                step.kind in _TREATMENTS
                and step.proof_status is ProofStatus.PROVEN
                and step.rule_id not in bypassed_rules
                and path.sink.endpoint_type in step.applicable_sinks
                and step.preconditions
                and step.evidence_refs
                and step.output_state in _SAFE_STATES
            ):
                continue
            path_has_effective_treatment = True
            effective.append((finding, step))
            evidence.update(step.evidence_refs)
            if step.output_label_states:
                path_safe_labels.update(
                    item.label for item in step.output_label_states if item.state in _SAFE_STATES
                )
            else:
                path_safe_labels.update(step.output_labels)
            preconditions = " ".join(step.preconditions).casefold()
            strong = strong or any(marker in preconditions for marker in _STRONG_CONTROL_MARKERS)
        if not path_has_effective_treatment or not set(path.sink.labels).issubset(path_safe_labels):
            every_path_fully_covered = False
    if not effective or not every_path_fully_covered:
        return 0, ()
    if len(effective) >= 2 and strong:
        level = 5
    elif strong:
        level = 4
    else:
        level = 3
    return level, tuple(sorted(evidence))


class AttackChainScorer:
    def __init__(self, config: ScoringConfig) -> None:
        self.config = config

    def score(
        self,
        cluster: RootCauseCluster,
        findings: dict[str, Finding],
        confidences: dict[str, FindingConfidence],
    ) -> ClusterRiskScore:
        members = tuple(findings[item] for item in cluster.member_finding_ids)
        confidence, engine_count = cluster_confidence(cluster, findings, confidences)
        dimensions = _dimension_score(cluster, members, confidence)
        weights = self.config.weights
        base = 20 * (
            weights["impact"] * dimensions.impact
            + weights["exploitability"] * dimensions.exploitability
            + weights["reachability"] * dimensions.reachability
            + weights["privilege_asset"] * dimensions.privilege_asset
            + weights["evidence"] * dimensions.evidence
            + weights["autonomy_persistence"] * dimensions.autonomy_persistence
        )
        mitigation, mitigation_evidence = effective_treatment_evidence(members)
        mitigated = base * (1 - 0.08 * mitigation)
        n_j = cluster.independent_reachable_count
        occurrence = min(1.35, 1 + 0.10 * math.log2(max(1, n_j)))
        final = min(100.0, mitigated * occurrence)
        trace = (
            f"C_j^c=min(1,max(C_i)+0.05*(m_j-1))={confidence:.6f}",
            f"m_j={engine_count} unique engines",
            f"I={dimensions.impact}",
            f"X={dimensions.exploitability}",
            f"R={dimensions.reachability}",
            f"P={dimensions.privilege_asset}",
            f"E={dimensions.evidence}",
            f"A={dimensions.autonomy_persistence}",
            f"B_j={base:.6f}",
            f"M_j={mitigation}",
            f"R_j^r={mitigated:.6f}",
            f"n_j={n_j} unique reachable locations",
            f"O_j={occurrence:.6f}",
            f"S_j={final:.6f}",
        )
        return ClusterRiskScore(
            cluster_id=cluster.cluster_id,
            attack_path_id=cluster.attack_path_id,
            member_finding_ids=cluster.member_finding_ids,
            cluster_confidence=confidence,
            independent_engine_count=engine_count,
            independent_reachable_count=n_j,
            dimensions=dimensions,
            base_score=base,
            mitigation_level=mitigation,
            mitigation_evidence=mitigation_evidence,
            mitigated_score=mitigated,
            occurrence_multiplier=occurrence,
            final_score=final,
            calculation_trace=trace,
        )
