from __future__ import annotations

from datetime import UTC, datetime, timedelta

from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.platform.models import (
    Actor,
    BaselineApproval,
    QueueName,
    Role,
    ScanEvidenceBundle,
    ScanTask,
    StoredScanResult,
    TaskBudget,
    TaskStatus,
)
from agentshield.agentguard.security_pipeline.skill.risk_gate import SkillRiskGateService
from agentshield.agentguard.tests.plans_v2.m04_helpers import (
    TARGET_HASH,
    cluster_result,
    exact_baseline,
    make_skill_raw,
)

NOW = datetime(2099, 7, 20, 8, 0, tzinfo=UTC)


def actor(*roles: Role, actor_id: str = "operator@example.test") -> Actor:
    return Actor(actor_id=actor_id, roles=frozenset(roles))


def running_skill_task() -> ScanTask:
    return ScanTask(
        task_id="task_" + "1" * 24,
        target_type=TargetType.SKILL,
        target_hash=TARGET_HASH,
        rule_version="skill-rules-1.1.0",
        scoring_version="skill-scoring-1.1.0",
        status=TaskStatus.RUNNING,
        queue=QueueName.STATIC,
        operator="operator@example.test",
        input_reference="archive-ref://tests/skill.zip",
        budget=TaskBudget(),
        created_at=NOW,
        updated_at=NOW,
    )


def skill_result(task: ScanTask | None = None) -> StoredScanResult:
    scan_task = task or running_skill_task()
    clustered = cluster_result(make_skill_raw(auto_triggered=True))
    decision = SkillRiskGateService().decide(clustered, now=NOW)
    return StoredScanResult(
        task=scan_task,
        evidence=ScanEvidenceBundle(
            findings=clustered.active_findings,
            clusters=clustered.clusters,
            attack_paths=clustered.attack_paths,
            taint_paths=tuple(
                finding.taint_path
                for finding in clustered.active_findings
                if finding.taint_path is not None
            ),
        ),
        decision=decision,
        rule_bundle_version="rules-bundle-1.1.0",
    )


def baseline_approval() -> BaselineApproval:
    finding = skill_result().evidence.findings[0]
    baseline = exact_baseline(finding, now=NOW).model_copy(
        update={
            "approved_at": NOW - timedelta(hours=1),
            "expires_at": NOW + timedelta(days=30),
            "approver": "approver@example.test",
        }
    )
    return BaselineApproval(
        baseline=baseline,
        approved_rule_version=baseline.rule_version,
        approved_target_hash=baseline.target_hash,
    )
