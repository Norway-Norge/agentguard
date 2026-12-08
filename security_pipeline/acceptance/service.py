"""M10 acceptance orchestration over M00-M09 evidence."""

from __future__ import annotations

import hashlib
import json

from agentshield.agentguard.security_pipeline.acceptance.models import (
    AcceptanceReport,
    AcceptanceRisk,
    CheckResult,
    EvidenceRecord,
    MetricId,
    ModuleAcceptance,
    MvpAcceptance,
    ReproducibilityRun,
)
from agentshield.agentguard.security_pipeline.acceptance.module_acceptance import assemble_milestones
from agentshield.agentguard.security_pipeline.acceptance.performance import assemble_metrics
from agentshield.agentguard.security_pipeline.acceptance.release import decide_release
from agentshield.agentguard.security_pipeline.governance.models import RuleReleaseReport


def _report_id(payload: object) -> str:
    encoded = json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return f"acceptance_{hashlib.sha256(encoded).hexdigest()[:24]}"


class AcceptanceService:
    """Create a complete, immutable acceptance report and derived release decision."""

    @staticmethod
    def evaluate(
        *,
        commit_sha: str,
        rule_release: RuleReleaseReport,
        modules: tuple[ModuleAcceptance, ...],
        mvp: tuple[MvpAcceptance, ...],
        max_dynamic_calls: int,
        evidence_by_metric: dict[MetricId, tuple[str, ...]],
        architecture: CheckResult,
        integration_checks: tuple[CheckResult, ...],
        security_checks: tuple[CheckResult, ...],
        traceability_checks: tuple[CheckResult, ...],
        reproducibility: tuple[ReproducibilityRun, ...],
        evidence: tuple[EvidenceRecord, ...],
        risks: tuple[AcceptanceRisk, ...] = (),
    ) -> AcceptanceReport:
        metrics = assemble_metrics(
            rule_release.metrics,
            max_dynamic_calls=max_dynamic_calls,
            evidence_by_metric=evidence_by_metric,
        )
        pre_milestone_passed = all(
            (
                architecture.passed,
                *(item.passed for item in modules),
                *(item.passed for item in mvp),
                *(item.passed for item in metrics),
                *(item.passed for item in integration_checks),
                *(item.passed for item in security_checks),
                *(item.passed for item in traceability_checks),
                *(
                    item.reproducible and item.calculation_trace_complete
                    for item in reproducibility
                ),
            )
        )
        all_evidence_ids = tuple(item.evidence_id for item in evidence)
        overall = CheckResult(
            check_id="m10.overall",
            passed=pre_milestone_passed,
            evidence_ids=all_evidence_ids,
            detail=(
                "all mandatory M10 gates passed"
                if pre_milestone_passed
                else "one or more mandatory M10 gates failed"
            ),
        )
        milestones = assemble_milestones(
            modules,
            architecture_check=architecture,
            overall_check=overall,
        )
        all_acceptance_passed = pre_milestone_passed and all(item.passed for item in milestones)
        decision = decide_release(
            all_acceptance_passed=all_acceptance_passed,
            metrics=metrics,
            risks=risks,
            rule_release=rule_release,
        )
        version = rule_release.bundle_manifest.version_lock.bundle_version
        identity = {
            "commit": commit_sha,
            "rules": version,
            "modules": [item.model_dump(mode="json") for item in modules],
            "metrics": [item.model_dump(mode="json") for item in metrics],
            "decision": decision.model_dump(mode="json"),
        }
        return AcceptanceReport(
            report_id=_report_id(identity),
            commit_sha=commit_sha,
            rule_bundle_version=version,
            rule_release_stage=rule_release.stage,
            rule_release_allowed=rule_release.release_allowed,
            modules=modules,
            milestones=milestones,
            mvp=mvp,
            metrics=metrics,
            integration_checks=integration_checks,
            security_checks=security_checks,
            traceability_checks=traceability_checks,
            reproducibility=reproducibility,
            evidence=evidence,
            risks=risks,
            decision=decision,
        )
