from __future__ import annotations

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.acceptance import (
    AcceptanceService,
    CheckResult,
    EvidenceRecord,
    MetricId,
    ModuleAcceptance,
    MvpAcceptance,
)
from agentshield.agentguard.security_pipeline.acceptance.end_to_end import compare_reports
from agentshield.agentguard.security_pipeline.acceptance.integration import (
    architecture_check,
    report_gate_check,
    traceability_check,
)
from agentshield.agentguard.security_pipeline.acceptance.models import MvpArea
from agentshield.agentguard.security_pipeline.acceptance.security import (
    dynamic_template_check,
    queue_isolation_check,
)
from agentshield.agentguard.security_pipeline.common.enums import ModuleId
from agentshield.agentguard.security_pipeline.governance.models import ReleaseStage
from agentshield.agentguard.security_pipeline.governance.release import ReleaseGovernance
from agentshield.agentguard.security_pipeline.platform.application import PolicyGate
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator
from agentshield.agentguard.tests.plans_v2.m08_helpers import NOW, bundle, candidate, registry
from agentshield.agentguard.tests.plans_v2.m09_helpers import skill_result

COMMIT_SHA = "c" * 40


def evidence(evidence_id: str) -> EvidenceRecord:
    return EvidenceRecord(
        evidence_id=evidence_id,
        source=f"pytest://tests/plans_v2/{evidence_id}",
        digest=canonical_sha256(evidence_id),
        automated=True,
        test_ids=(f"test_{evidence_id.removeprefix('evidence_')}",),
    )


def check(check_id: str, evidence_id: str, *, passed: bool = True) -> CheckResult:
    return CheckResult(
        check_id=check_id,
        passed=passed,
        evidence_ids=(evidence_id,),
        detail=f"{check_id} {'passed' if passed else 'failed'}",
    )


def module_results() -> tuple[ModuleAcceptance, ...]:
    return tuple(
        ModuleAcceptance(
            module_id=module,
            checks=(
                check(
                    f"{module.value.lower()}.acceptance",
                    f"evidence_module_{module.value.lower()}",
                ),
            ),
            passed=True,
        )
        for module in ModuleId
        if module not in {ModuleId.M00, ModuleId.M10}
    )


def mvp_results() -> tuple[MvpAcceptance, ...]:
    return tuple(
        MvpAcceptance(
            area=area,
            checks=(check(f"mvp.{area.value}", f"evidence_mvp_{area.value}"),),
            passed=True,
        )
        for area in MvpArea
    )


def release_report(stage: ReleaseStage = ReleaseStage.PRODUCTION):
    governance = ReleaseGovernance(registry())
    current = candidate()
    if stage in {ReleaseStage.SHADOW, ReleaseStage.CANARY, ReleaseStage.PRODUCTION}:
        current = governance.promote(
            current,
            target=ReleaseStage.SHADOW,
            actor="m10-ci",
            reason="shadow evidence",
            recorded_at=NOW,
        )
    if stage in {ReleaseStage.CANARY, ReleaseStage.PRODUCTION}:
        current = governance.promote(
            current,
            target=ReleaseStage.CANARY,
            actor="m10-ci",
            reason="canary evidence",
            recorded_at=NOW,
        )
    if stage is ReleaseStage.PRODUCTION:
        current = governance.promote(
            current,
            target=ReleaseStage.PRODUCTION,
            actor="m10-ci",
            reason="production evidence",
            recorded_at=NOW,
        )
    return governance.report(current, created_at=NOW)


def evidence_catalog() -> tuple[EvidenceRecord, ...]:
    ids = {
        "evidence_architecture",
        "evidence_report_gate",
        "evidence_traceability",
        "evidence_dynamic_templates",
        "evidence_queue_isolation",
        "evidence_reproducibility",
        *(f"evidence_module_m{index:02d}" for index in range(1, 10)),
        *(f"evidence_mvp_{area.value}" for area in MvpArea),
        *(f"evidence_metric_{metric.value}" for metric in MetricId),
    }
    return tuple(evidence(item) for item in sorted(ids))


def passing_acceptance(
    *,
    stage: ReleaseStage = ReleaseStage.PRODUCTION,
    rule_release_override=None,
):
    scan_report = ReportGenerator().generate(skill_result())
    gate = PolicyGate().evaluate(scan_report)
    rule_release = rule_release_override or release_report(stage)
    metric_evidence = {metric: (f"evidence_metric_{metric.value}",) for metric in MetricId}
    return AcceptanceService.evaluate(
        commit_sha=COMMIT_SHA,
        rule_release=rule_release,
        modules=module_results(),
        mvp=mvp_results(),
        max_dynamic_calls=max(item.max_calls for item in bundle().dynamic_templates),
        evidence_by_metric=metric_evidence,
        architecture=architecture_check(evidence_id="evidence_architecture"),
        integration_checks=(
            report_gate_check(((scan_report, gate),), evidence_id="evidence_report_gate"),
        ),
        security_checks=(
            dynamic_template_check(bundle(), evidence_id="evidence_dynamic_templates"),
            queue_isolation_check(evidence_id="evidence_queue_isolation"),
        ),
        traceability_checks=(
            traceability_check((scan_report,), evidence_id="evidence_traceability"),
        ),
        reproducibility=(
            compare_reports(
                scan_report,
                scan_report,
                commit_sha=COMMIT_SHA,
                rule_bundle_version=rule_release.bundle_manifest.version_lock.bundle_version,
            ),
        ),
        evidence=evidence_catalog(),
    )
