"""M09 task orchestration without detector or scoring reimplementation."""

from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from loguru import logger
from pydantic import ValidationError

from agentshield.agentguard.core.ids import canonical_sha256
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.platform.application.gate import PolicyGate
from agentshield.agentguard.security_pipeline.platform.application.queues import TaskQueue, WorkerProfile
from agentshield.agentguard.security_pipeline.platform.models import (
    Actor,
    AuditAction,
    AuditTrail,
    BaselineApproval,
    HeaderReference,
    PolicyGateResult,
    QueueName,
    ReportFormat,
    Role,
    ScanTask,
    StoredScanResult,
    TaskBudget,
    TaskStatus,
    utc_now,
)
from agentshield.agentguard.security_pipeline.platform.reporting import ReportGenerator, ReportRenderer
from agentshield.agentguard.security_pipeline.platform.security import (
    AuthorizationRegistry,
    RemoteAuthorization,
    build_audit_event,
    require_role,
    sanitize_finding,
    verify_audit_chain,
)
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository


class TaskNotFoundError(LookupError):
    pass


class InvalidTaskTransitionError(ValueError):
    pass


class ScanExecutor(Protocol):
    def execute(self, task: ScanTask, profile: WorkerProfile) -> StoredScanResult: ...


def _execution_failure_reason(error: Exception) -> str:
    """Expose the failed contract field without persisting validated input values."""

    if isinstance(error, ValidationError):
        details = error.errors(include_url=False, include_context=False, include_input=False)
        if details:
            first = details[0]
            location = ".".join(str(item) for item in first.get("loc", ())) or "contract"
            return f"ValidationError: {location}: {first.get('msg', 'validation failed')}"
    return type(error).__name__


_TRANSITIONS: dict[TaskStatus, frozenset[TaskStatus]] = {
    TaskStatus.WAITING: frozenset(
        {
            TaskStatus.RUNNING,
            TaskStatus.FAILED,
            TaskStatus.POLICY_BLOCKED,
        }
    ),
    TaskStatus.RUNNING: frozenset(
        {
            TaskStatus.COMPLETED,
            TaskStatus.FAILED,
            TaskStatus.BUDGET_TERMINATED,
            TaskStatus.POLICY_BLOCKED,
        }
    ),
    TaskStatus.COMPLETED: frozenset(),
    TaskStatus.FAILED: frozenset(),
    TaskStatus.BUDGET_TERMINATED: frozenset(),
    TaskStatus.POLICY_BLOCKED: frozenset(),
}


class ScanApplicationService:
    def __init__(
        self,
        *,
        repository: PlatformRepository,
        authorizations: AuthorizationRegistry,
        static_executor: ScanExecutor | None = None,
        dynamic_executor: ScanExecutor | None = None,
        queue: TaskQueue | None = None,
        report_generator: ReportGenerator | None = None,
        renderer: ReportRenderer | None = None,
        gate: PolicyGate | None = None,
    ) -> None:
        self._repository = repository
        self._authorizations = authorizations
        self._executors = {
            QueueName.STATIC: static_executor,
            QueueName.DYNAMIC: dynamic_executor,
        }
        self.queue = queue or TaskQueue()
        self._report_generator = report_generator or ReportGenerator()
        self._renderer = renderer or ReportRenderer()
        self._gate = gate or PolicyGate()
        self._static_completed_hook: Callable[[StoredScanResult], object] | None = None

    def set_static_completed_hook(
        self,
        hook: Callable[[StoredScanResult], object] | None,
    ) -> None:
        """Register post-static scheduling without coupling the platform to MCP runtime code."""

        self._static_completed_hook = hook

    def submit_static(
        self,
        *,
        actor: Actor,
        target_type: TargetType,
        target_hash: str,
        input_reference: str,
        rule_version: str,
        scoring_version: str,
        budget: TaskBudget,
        detection_mode: DetectionMode = DetectionMode.ENFORCED_GATE,
    ) -> ScanTask:
        require_role(actor, Role.SCAN_OPERATOR)
        if target_type not in {TargetType.SKILL, TargetType.MCP_SOURCE}:
            raise ValueError("static submission only accepts Skill or MCP source")
        return self._create_task(
            actor=actor,
            target_type=target_type,
            target_hash=target_hash,
            input_reference=input_reference,
            rule_version=rule_version,
            scoring_version=scoring_version,
            budget=budget,
            queue=QueueName.STATIC,
            authorization_id=None,
            detection_mode=detection_mode,
        )

    def register_remote_authorization(
        self,
        actor: Actor,
        authorization: RemoteAuthorization,
    ) -> RemoteAuthorization:
        require_role(actor, Role.ADMIN)
        if authorization.approved_by != actor.actor_id:
            raise ValueError("authorization approver must match the authenticated actor")
        self._authorizations.register(authorization)
        return authorization

    def submit_remote(
        self,
        *,
        actor: Actor,
        target_hash: str,
        target_url: str,
        transport: str,
        threat_profile: str,
        header_references: tuple[HeaderReference, ...],
        authorization_id: str,
        rule_version: str,
        scoring_version: str,
        budget: TaskBudget,
    ) -> ScanTask:
        require_role(actor, Role.REMOTE_SCANNER)
        self._authorizations.require(
            authorization_id,
            target_hash=target_hash,
            target_url=target_url,
            threat_profile=threat_profile,
            header_references=header_references,
        )
        return self._create_task(
            actor=actor,
            target_type=TargetType.MCP_REMOTE,
            target_hash=target_hash,
            input_reference=None,
            target_url=target_url,
            transport=transport,
            threat_profile=threat_profile,
            header_references=header_references,
            rule_version=rule_version,
            scoring_version=scoring_version,
            budget=budget,
            queue=QueueName.DYNAMIC,
            authorization_id=authorization_id,
            detection_mode=DetectionMode.ENFORCED_GATE,
        )

    def _create_task(
        self,
        *,
        actor: Actor,
        target_type: TargetType,
        target_hash: str,
        input_reference: str | None,
        rule_version: str,
        scoring_version: str,
        budget: TaskBudget,
        queue: QueueName,
        authorization_id: str | None,
        detection_mode: DetectionMode,
        target_url: str | None = None,
        transport: str | None = None,
        threat_profile: str | None = None,
        header_references: tuple[HeaderReference, ...] = (),
    ) -> ScanTask:
        now = utc_now()
        digest = canonical_sha256(
            {
                "actor": actor.actor_id,
                "target": target_hash,
                "type": target_type,
                "created_at": now.isoformat(),
                "detection_mode": detection_mode,
            }
        )
        task = ScanTask(
            task_id=f"task_{digest[:24]}",
            target_type=target_type,
            target_hash=target_hash,
            detection_mode=detection_mode,
            rule_version=rule_version,
            scoring_version=scoring_version,
            status=TaskStatus.WAITING,
            queue=queue,
            operator=actor.actor_id,
            input_reference=input_reference,
            target_url=target_url,
            transport=transport,
            threat_profile=threat_profile,
            header_references=header_references,
            authorization_id=authorization_id,
            budget=budget,
            created_at=now,
            updated_at=now,
        )
        self._repository.save_task(task)
        self.queue.enqueue(queue, task.task_id)
        self._audit(
            action=AuditAction.TASK_CREATED,
            actor=actor.actor_id,
            task=task,
            details={
                "queue": queue,
                "status": TaskStatus.WAITING,
                "detection_mode": detection_mode,
            },
        )
        return task

    def run_next(self, queue: QueueName) -> ScanTask | None:
        task_id = self.queue.dequeue(queue)
        if task_id is None:
            return None
        task = self.require_task(task_id)
        executor = self._executors[queue]
        if executor is None:
            return self._transition(
                task,
                TaskStatus.FAILED,
                actor="worker",
                error_code="executor_unavailable",
                reason=f"{queue.value} executor is not configured",
            )
        running = self._transition(task, TaskStatus.RUNNING, actor="worker")
        try:
            result = executor.execute(running, self.queue.profile(queue))
            completed_result_task = ScanTask.model_validate(
                running.model_copy(
                    update={
                        "status": TaskStatus.COMPLETED,
                        "updated_at": utc_now(),
                        "error_code": None,
                        "status_reason": None,
                    }
                ).model_dump(mode="json")
            )
            provisional = result.model_copy(update={"task": completed_result_task})
            report = self._report_generator.generate(
                provisional,
                baselines=self._result_baselines(provisional),
            )
            self._repository.save_result(provisional)
            self._repository.save_report(report)
            completed = self._transition(running, TaskStatus.COMPLETED, actor="worker")
            if queue is QueueName.STATIC and self._static_completed_hook is not None:
                try:
                    self._static_completed_hook(provisional)
                except Exception as exc:
                    logger.warning(
                        "automatic dynamic scheduling failed after static task {}: {}",
                        provisional.task.task_id,
                        type(exc).__name__,
                    )
            return completed
        except TimeoutError as exc:
            return self._transition(
                running,
                TaskStatus.BUDGET_TERMINATED,
                actor="worker",
                error_code="budget_exhausted",
                reason=str(exc) or "task budget exhausted",
            )
        except Exception as exc:
            logger.exception(
                "scan task failed: task_id={} queue={} error_type={}",
                running.task_id,
                queue.value,
                type(exc).__name__,
            )
            return self._transition(
                running,
                TaskStatus.FAILED,
                actor="worker",
                error_code="execution_failed",
                reason=_execution_failure_reason(exc),
            )

    def _result_baselines(self, result: StoredScanResult) -> tuple[BaselineApproval, ...]:
        decision = result.decision
        if decision is None or not hasattr(decision, "baseline_audit"):
            return ()
        baseline_ids = {
            audit.baseline_id
            for audit in decision.baseline_audit
            if audit.accepted and audit.baseline_id
        }
        return tuple(
            approval
            for baseline_id in sorted(baseline_ids)
            if (approval := self._repository.get_baseline(baseline_id)) is not None
        )

    def _transition(
        self,
        task: ScanTask,
        status: TaskStatus,
        *,
        actor: str,
        error_code: str | None = None,
        reason: str | None = None,
    ) -> ScanTask:
        if status not in _TRANSITIONS[task.status]:
            raise InvalidTaskTransitionError(f"{task.status} cannot transition to {status}")
        updated = task.model_copy(
            update={
                "status": status,
                "updated_at": utc_now(),
                "error_code": error_code,
                "status_reason": reason,
            }
        )
        updated = ScanTask.model_validate(updated.model_dump(mode="json"))
        self._repository.save_task(updated)
        self._audit(
            action=AuditAction.STATUS_CHANGED,
            actor=actor,
            task=updated,
            details={"from": task.status, "to": status},
        )
        return updated

    def require_task(self, task_id: str) -> ScanTask:
        task = self._repository.get_task(task_id)
        if task is None:
            raise TaskNotFoundError(task_id)
        return task

    def findings(self, actor: Actor, task_id: str) -> tuple[object, ...]:
        require_role(actor, Role.REPORT_READER)
        result = self._repository.get_result(task_id)
        if result is None:
            raise TaskNotFoundError(task_id)
        return tuple(sanitize_finding(item) for item in result.evidence.findings)

    def report(self, actor: Actor, task_id: str, format_: ReportFormat) -> dict[str, object] | str:
        require_role(actor, Role.REPORT_READER)
        report = self._repository.get_report(task_id)
        if report is None:
            raise TaskNotFoundError(task_id)
        self._audit(
            action=AuditAction.REPORT_READ,
            actor=actor.actor_id,
            task=self.require_task(task_id),
            details={"format": format_},
        )
        return self._renderer.render(report, format_)

    def sensitive_dynamic_evidence(self, actor: Actor, task_id: str) -> tuple[object, ...]:
        require_role(actor, Role.SENSITIVE_EVIDENCE_READER)
        result = self._repository.get_result(task_id)
        if result is None:
            raise TaskNotFoundError(task_id)
        self._audit(
            action=AuditAction.SENSITIVE_EVIDENCE_READ,
            actor=actor.actor_id,
            task=result.task,
            details={"records": str(len(result.evidence.dynamic_invocations))},
        )
        return result.evidence.dynamic_invocations

    def audit_trail(self, actor: Actor, task_id: str) -> AuditTrail:
        require_role(actor, Role.ADMIN)
        task = self.require_task(task_id)
        self._audit(
            action=AuditAction.AUDIT_READ,
            actor=actor.actor_id,
            task=task,
            details={"scope": "task"},
        )
        all_events = self._repository.list_audit()
        events = tuple(item for item in all_events if item.task_id == task_id)
        return AuditTrail(
            task_id=task_id,
            chain_valid=verify_audit_chain(all_events),
            total_event_count=len(all_events),
            chain_head_hash=all_events[-1].event_hash if all_events else None,
            events=events,
            chain_events=all_events,
        )

    def approve_baseline(
        self,
        actor: Actor,
        approval: BaselineApproval,
        *,
        current_target_hash: str,
        current_rule_version: str,
    ) -> BaselineApproval:
        require_role(actor, Role.BASELINE_APPROVER)
        baseline = approval.baseline
        if baseline.approver != actor.actor_id:
            raise ValueError("authenticated approver must match the approval record")
        if baseline.expires_at <= utc_now():
            raise ValueError("expired baseline cannot be approved")
        if approval.approved_target_hash != current_target_hash:
            raise ValueError("approval cannot apply to a different target hash")
        if approval.approved_rule_version != current_rule_version:
            raise ValueError("approval cannot apply to a different rule version")
        self._repository.save_baseline(approval)
        task = next(
            (
                item
                for item in (
                    self._repository.get_task(task_id)
                    for task_id in self.queue.pending(QueueName.STATIC)
                )
                if item and item.target_hash == current_target_hash
            ),
            None,
        )
        self._audit(
            action=AuditAction.BASELINE_APPROVED,
            actor=actor.actor_id,
            task=task,
            target_hash=current_target_hash,
            rule_version=current_rule_version,
            details={"baseline_id": baseline.baseline_id},
        )
        return approval

    def evaluate_gate(self, actor: Actor, task_id: str) -> PolicyGateResult:
        require_role(actor, Role.REPORT_READER)
        task = self.require_task(task_id)
        if task.detection_mode is not DetectionMode.ENFORCED_GATE:
            raise ValueError("policy enforcement is available only for enforced Gate tasks")
        report = self._repository.get_report(task_id)
        if report is None:
            raise TaskNotFoundError(task_id)
        result = self._gate.evaluate(report)
        self._audit(
            action=AuditAction.POLICY_EVALUATED,
            actor=actor.actor_id,
            task=task,
            details={
                "recommendation": result.recommendation,
                "passed": str(result.passed).lower(),
            },
        )
        return result

    def _audit(
        self,
        *,
        action: AuditAction,
        actor: str,
        details: dict[str, str],
        task: ScanTask | None = None,
        target_hash: str | None = None,
        rule_version: str | None = None,
    ) -> None:
        self._repository.append_audit_atomic(
            lambda previous_hash: build_audit_event(
                action=action,
                actor=actor,
                previous_hash=previous_hash,
                task_id=task.task_id if task else None,
                authorization_id=task.authorization_id if task else None,
                target_hash=task.target_hash if task else target_hash,
                rule_version=task.rule_version if task else rule_version,
                details=details,
            )
        )
