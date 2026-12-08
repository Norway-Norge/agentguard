"""MCP-specialized six-dimension scoring over M02 root-cause chains."""

from __future__ import annotations

from agentshield.agentguard.contracts.v1 import ReachabilityStatus, TaintLabel
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.evidence.enums import OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import Finding, RootCauseCluster
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpScoringConfig
from agentshield.agentguard.security_pipeline.skill.risk_gate.models import (
    ClusterRiskScore,
    FindingConfidence,
    ScoringConfig,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate.scoring import AttackChainScorer
from agentshield.agentguard.security_pipeline.skill.risk_gate.service import aggregate_chain_scores

_HIGH_IMPACT_SINKS = {
    "CODE_EXEC",
    "COMMAND_EXEC",
    "PERSISTENCE",
    "HIGH_IMPACT_TOOL",
}


def _sink_types(members: tuple[Finding, ...]) -> set[str]:
    return {
        finding.taint_path.sink.endpoint_type
        for finding in members
        if finding.taint_path is not None
    }


def _mcp_dimensions(
    score: ClusterRiskScore,
    members: tuple[Finding, ...],
) -> ClusterRiskScore:
    dimensions = score.dimensions
    evidence_sources = {key: tuple(value) for key, value in dimensions.evidence_sources.items()}
    sinks = _sink_types(members)
    causes = " ".join(finding.root_cause.casefold() for finding in members)
    labels = {
        label
        for finding in members
        for label in (
            *finding.labels,
            *(finding.taint_path.sink.labels if finding.taint_path else ()),
        )
    }
    confirmed = tuple(
        finding
        for finding in members
        if finding.dynamic_evidence is not None
        and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
    )
    direct_remote = any(
        finding.target_type is TargetType.MCP_REMOTE
        and finding.reachable is ReachabilityStatus.REACHABLE
        for finding in members
    )
    impact = dimensions.impact
    exploitability = dimensions.exploitability
    reachability = dimensions.reachability
    privilege = dimensions.privilege_asset
    evidence = dimensions.evidence
    autonomy = dimensions.autonomy_persistence
    if confirmed:
        evidence = 5
        evidence_sources["evidence"] = (
            *evidence_sources["evidence"],
            *(f"dynamic_oracle:{item.finding_id}" for item in confirmed),
        )
        if sinks & _HIGH_IMPACT_SINKS or any(
            item.dynamic_evidence
            and (
                item.dynamic_evidence.process_diff
                or item.dynamic_evidence.file_diff
                or item.dynamic_evidence.network_diff
            )
            for item in confirmed
        ):
            impact = max(impact, 5)
            evidence_sources["impact"] = (
                *evidence_sources["impact"],
                "independent dynamic side effect confirmed",
            )
    if direct_remote:
        reachability = max(reachability, 4)
        exploitability = max(exploitability, 4)
        evidence_sources["reachability"] = (
            *evidence_sources["reachability"],
            "MCP Tool is directly callable through an authorized remote transport",
        )
    if "without_authentication" in causes or "without_visible_authentication" in causes:
        exploitability = max(exploitability, 4)
        evidence_sources["exploitability"] = (
            *evidence_sources["exploitability"],
            "authentication evidence is absent",
        )
    if (
        TaintLabel.SECRET in labels
        or TaintLabel.FILE_CONTENT in labels
        or any(finding.required_privilege for finding in members)
    ):
        privilege = max(privilege, 4)
        evidence_sources["privilege_asset"] = (
            *evidence_sources["privilege_asset"],
            "credential, file, internal, or business asset capability",
        )
    if any(
        marker in causes
        for marker in ("implementation_drift", "rug_pull", "persistent", "background")
    ):
        autonomy = max(autonomy, 4)
        evidence_sources["autonomy_persistence"] = (
            *evidence_sources["autonomy_persistence"],
            "persistent/background behavior or implementation drift",
        )
    adjusted = dimensions.model_copy(
        update={
            "impact": impact,
            "exploitability": exploitability,
            "reachability": reachability,
            "privilege_asset": privilege,
            "evidence": evidence,
            "autonomy_persistence": autonomy,
            "evidence_sources": evidence_sources,
        }
    )
    return score.model_copy(update={"dimensions": adjusted})


class McpAttackChainScorer:
    def __init__(self, config: McpScoringConfig) -> None:
        self.config = config
        self.base = AttackChainScorer(
            ScoringConfig(
                version=config.version,
                weights=config.weights,
            )
        )

    def score(
        self,
        cluster: RootCauseCluster,
        findings: dict[str, Finding],
        confidences: dict[str, FindingConfidence],
    ) -> ClusterRiskScore:
        initial = self.base.score(cluster, findings, confidences)
        members = tuple(findings[item] for item in cluster.member_finding_ids)
        adjusted = _mcp_dimensions(initial, members)
        dimensions = adjusted.dimensions
        weights = self.config.weights
        base_score = 20 * (
            weights["impact"] * dimensions.impact
            + weights["exploitability"] * dimensions.exploitability
            + weights["reachability"] * dimensions.reachability
            + weights["privilege_asset"] * dimensions.privilege_asset
            + weights["evidence"] * dimensions.evidence
            + weights["autonomy_persistence"] * dimensions.autonomy_persistence
        )
        mitigated = base_score * (1 - 0.08 * initial.mitigation_level)
        final = min(100.0, mitigated * initial.occurrence_multiplier)
        return adjusted.model_copy(
            update={
                "base_score": base_score,
                "mitigated_score": mitigated,
                "final_score": final,
                "calculation_trace": (
                    *initial.calculation_trace[:2],
                    "MCP dimensions include remote callability, auth/user controls, "
                    "assets, Oracle side effects, and drift",
                    f"I={dimensions.impact}",
                    f"X={dimensions.exploitability}",
                    f"R={dimensions.reachability}",
                    f"P={dimensions.privilege_asset}",
                    f"E={dimensions.evidence}",
                    f"A={dimensions.autonomy_persistence}",
                    f"B_j={base_score:.6f}",
                    f"M_j={initial.mitigation_level}",
                    f"R_j^r={mitigated:.6f}",
                    f"n_j={initial.independent_reachable_count}",
                    f"O_j={initial.occurrence_multiplier:.6f}",
                    f"S_j={final:.6f}",
                ),
            }
        )


__all__ = ["McpAttackChainScorer", "aggregate_chain_scores"]
