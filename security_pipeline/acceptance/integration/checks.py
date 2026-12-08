"""Cross-module M10 checks that prevent duplicated or conflicting decisions."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.acceptance.models import CheckResult
from agentshield.agentguard.security_pipeline.common.dependencies import validate_architecture
from agentshield.agentguard.security_pipeline.platform.models import PolicyGateResult, ScanReport


def architecture_check(*, evidence_id: str) -> CheckResult:
    report = validate_architecture()
    return CheckResult(
        check_id="integration.architecture",
        passed=report.is_valid,
        evidence_ids=(evidence_id,),
        detail=(
            "M00 ownership, contracts, dependency graph and pipelines are valid"
            if report.is_valid
            else "; ".join(f"{item.code}: {item.message}" for item in report.issues)
        ),
    )


def report_gate_check(
    pairs: tuple[tuple[ScanReport, PolicyGateResult], ...],
    *,
    evidence_id: str,
) -> CheckResult:
    if not pairs:
        return CheckResult(
            check_id="integration.report_gate",
            passed=False,
            evidence_ids=(evidence_id,),
            detail="at least one report/Gate pair is required",
        )
    mismatches: list[str] = []
    for report, gate in pairs:
        if (
            report.task_id != gate.task_id
            or report.target_hash != gate.target_hash
            or report.recommendation != gate.recommendation
            or report.hard_block != gate.hard_block
            or report.hard_block_reasons != gate.reasons
        ):
            mismatches.append(report.report_id)
    return CheckResult(
        check_id="integration.report_gate",
        passed=not mismatches,
        evidence_ids=(evidence_id,),
        detail=(
            "API report and policy Gate share one recommendation and Hard Block conclusion"
            if not mismatches
            else f"report/Gate conflicts: {', '.join(mismatches)}"
        ),
    )


def traceability_check(
    reports: tuple[ScanReport, ...],
    *,
    evidence_id: str,
) -> CheckResult:
    failures: list[str] = []
    for report in reports:
        finding_ids = {item.finding_id for item in report.findings}
        cluster_by_id = {item.cluster_id: item for item in report.clusters}
        path_by_id = {item.attack_path_id: item for item in report.attack_paths}
        active_ids = {item.finding_id for item in report.findings if item.active}
        clustered_ids = {
            finding_id for cluster in report.clusters for finding_id in cluster.member_finding_ids
        }
        path_ids = {
            finding_id for path in report.attack_paths for finding_id in path.member_finding_ids
        }
        linked = all(
            cluster.attack_path_id in path_by_id
            and path_by_id[cluster.attack_path_id].cluster_id == cluster.cluster_id
            for cluster in report.clusters
        )
        original_evidence = all(
            item.evidence and (item.location is not None or item.dynamic_evidence is not None)
            for item in report.findings
            if item.active
        )
        complete = (
            active_ids.issubset(clustered_ids)
            and active_ids.issubset(path_ids)
            and all(path.cluster_id in cluster_by_id for path in report.attack_paths)
            and linked
            and original_evidence
            and (
                set(report.trace_coverage.expected_trace_ids)
                == set(report.trace_coverage.included_trace_ids)
            )
            and set(path_ids).issubset(finding_ids)
        )
        if not complete:
            failures.append(report.report_id)
    return CheckResult(
        check_id="integration.full_traceability",
        passed=bool(reports) and not failures,
        evidence_ids=(evidence_id,),
        detail=(
            "recommendations trace through attack paths, clusters, Findings and original evidence"
            if reports and not failures
            else f"incomplete report traceability: {', '.join(failures) or 'no reports'}"
        ),
    )
