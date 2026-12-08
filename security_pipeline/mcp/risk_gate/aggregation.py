"""M02 cluster consumption with explicit static/dynamic fusion accounting."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.evidence.enums import EvidenceOrigin, OracleStatus
from agentshield.agentguard.security_pipeline.evidence.models import ClusterResult, Finding
from agentshield.agentguard.security_pipeline.mcp.risk_gate.models import McpAggregationRecord


def aggregation_records(result: ClusterResult) -> tuple[McpAggregationRecord, ...]:
    findings: dict[str, Finding] = {
        finding.finding_id: finding for finding in result.active_findings
    }
    records: list[McpAggregationRecord] = []
    seen_findings: set[str] = set()
    for cluster in result.clusters:
        members = tuple(findings[item] for item in cluster.member_finding_ids)
        static_ids = tuple(
            sorted(
                finding.finding_id for finding in members if finding.origin is EvidenceOrigin.STATIC
            )
        )
        dynamic_ids = tuple(
            sorted(
                finding.finding_id
                for finding in members
                if finding.origin is EvidenceOrigin.DYNAMIC
            )
        )
        confirmed_ids = tuple(
            sorted(
                finding.finding_id
                for finding in members
                if finding.dynamic_evidence is not None
                and finding.dynamic_evidence.oracle_status is OracleStatus.CONFIRMED
            )
        )
        overlap = seen_findings.intersection(cluster.member_finding_ids)
        if overlap:
            raise ValueError("one Finding cannot be scored in multiple MCP root-cause chains")
        seen_findings.update(cluster.member_finding_ids)
        drift = any(
            finding.root_cause.casefold() in {"implementation_drift", "rug_pull"}
            for finding in members
        )
        records.append(
            McpAggregationRecord(
                cluster_id=cluster.cluster_id,
                attack_path_id=cluster.attack_path_id,
                member_finding_ids=cluster.member_finding_ids,
                static_finding_ids=static_ids,
                dynamic_finding_ids=dynamic_ids,
                confirmed_dynamic_finding_ids=confirmed_ids,
                pure_dynamic=bool(dynamic_ids and not static_ids),
                implementation_drift=drift,
                calculation_trace=(
                    "M02 root-cause cluster is the single scoring unit",
                    f"static_members={','.join(static_ids) or 'none'}",
                    f"dynamic_members={','.join(dynamic_ids) or 'none'}",
                    f"confirmed_dynamic={','.join(confirmed_ids) or 'none'}",
                    "dynamic evidence strengthens confidence and dimensions; "
                    "it does not create another score",
                    (
                        "implementation drift remains an independent chain"
                        if drift
                        else "ordinary static/dynamic root-cause fusion"
                    ),
                ),
            )
        )
    if seen_findings != set(findings):
        raise ValueError("every active MCP Finding must belong to exactly one M02 cluster")
    return tuple(records)
