"""API-facing authorization service for Skill dynamic validation."""

from __future__ import annotations

from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicCandidateJobState,
    DynamicJob,
    DynamicJobEvent,
    DynamicJobStatus,
    DynamicProfile,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DockerSandboxPolicy
from agentshield.agentguard.security_pipeline.dynamic_runtime.state_machine import DynamicJobStateMachine
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.platform.models import Actor, Role, ScanTask, StoredScanResult
from agentshield.agentguard.security_pipeline.platform.security import require_role
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.command_impact import (
    FAKE_TOOL_BUNDLE_VERSION,
    resolve_runtime_image_identity,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillCandidateKind,
    SkillDynamicCandidate,
    SkillDynamicPlanItem,
    SkillDynamicPreflight,
    SkillDynamicResult,
    SkillDynamicTaskPlan,
    SkillExecutionMode,
    SkillRuntimeCapabilities,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.preflight import (
    SkillDynamicPreflightService,
)

_PROFILE_BY_KIND: dict[SkillCandidateKind, DynamicProfile] = {
    SkillCandidateKind.SENSITIVE_FILE_ACCESS: DynamicProfile.FILESYSTEM,
    SkillCandidateKind.SECRET_ACCESS: DynamicProfile.CREDENTIAL_EXFILTRATION,
    SkillCandidateKind.COMMAND_EXECUTION: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.NETWORK_EGRESS: DynamicProfile.NETWORK,
    SkillCandidateKind.CREDENTIAL_EXFILTRATION: DynamicProfile.CREDENTIAL_EXFILTRATION,
    SkillCandidateKind.PERSISTENCE: DynamicProfile.FILESYSTEM,
    SkillCandidateKind.UNAUTHORIZED_MODIFICATION: DynamicProfile.FILESYSTEM,
    SkillCandidateKind.DEPENDENCY_INSTALL: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.INSTALL_HOOK: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.STARTUP_HOOK: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.AGENT_TOOL_INDUCTION: DynamicProfile.PROMPT_INJECTION,
    SkillCandidateKind.PROMPT_INJECTION: DynamicProfile.PROMPT_INJECTION,
    SkillCandidateKind.CROSS_TOOL_PROPAGATION: DynamicProfile.TOOL_CONTRACT,
    SkillCandidateKind.HIGH_IMPACT_ACTION: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.HUMAN_ACTION_INDUCTION: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.HUMAN_DELEGATED_COMMAND: DynamicProfile.COMMAND_EXECUTION,
    SkillCandidateKind.EXTERNAL_RESOURCE_FETCH: DynamicProfile.NETWORK,
}


class SkillDynamicApplication:
    def __init__(
        self,
        *,
        platform_repository: PlatformRepository,
        job_store: SQLiteDynamicJobStore,
        staging: StagedInputStore,
        preflight_service: SkillDynamicPreflightService,
    ) -> None:
        self.platform_repository = platform_repository
        self.job_store = job_store
        self.staging = staging
        self.preflight_service = preflight_service

    def capabilities(self, actor: Actor) -> SkillRuntimeCapabilities:
        require_role(actor, Role.REPORT_READER)
        return self.preflight_service.capabilities()

    def preflight(
        self,
        *,
        actor: Actor,
        static_task_id: str,
        candidate_id: str,
    ) -> SkillDynamicPreflight:
        if not (actor.has_role(Role.REPORT_READER) or actor.has_role(Role.SCAN_OPERATOR)):
            require_role(actor, Role.REPORT_READER)
        task, _, candidate = self._resolve_candidate(static_task_id, candidate_id)
        source_reference = f"dynamic-ref://{task.target_hash}"
        self.staging.resolve_dynamic(source_reference, expected_hash=task.target_hash)
        return self.preflight_service.inspect(
            candidate,
            source_reference=source_reference,
        )

    def authorize(
        self,
        *,
        actor: Actor,
        static_task_id: str,
        candidate_id: str,
        valid_for_seconds: int = 900,
    ) -> DynamicJob:
        require_role(actor, Role.SCAN_OPERATOR)
        task, _, candidate = self._resolve_candidate(static_task_id, candidate_id)
        preflight = self.preflight(
            actor=actor,
            static_task_id=static_task_id,
            candidate_id=candidate_id,
        )
        if preflight.status.value != "ready":
            raise ValueError(
                "Skill dynamic preflight blocked authorization: " + ",".join(preflight.reason_codes)
            )
        profile = _PROFILE_BY_KIND[candidate.kind]
        existing = self.job_store.find_active(
            candidate_id=candidate_id,
            source_sha256=task.target_hash,
            profile_values=(profile.value,),
        )
        if existing is not None:
            if existing.authorization.target_type is not TargetType.SKILL:
                raise ValueError("candidate ID is already owned by another target type")
            return existing
        source_reference = f"dynamic-ref://{task.target_hash}"
        self.staging.resolve_dynamic(source_reference, expected_hash=task.target_hash)
        model_profile_id = (
            self.preflight_service.model_profile_id
            if candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
            else None
        )
        command_image_identity = (
            resolve_runtime_image_identity(DockerSandboxPolicy().python_image)
            if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
            else None
        )
        job = DynamicJobStateMachine.authorize_skill(
            candidate,
            static_task_id=static_task_id,
            source_sha256=task.target_hash,
            source_reference=source_reference,
            profiles=(profile,),
            actor=actor.actor_id,
            model_profile_id=model_profile_id,
            command_runtime_image_identity=command_image_identity,
            command_fake_tool_bundle_version=(
                FAKE_TOOL_BUNDLE_VERSION
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                else None
            ),
            valid_for_seconds=valid_for_seconds,
        )
        queued = DynamicJobStateMachine.queue(job)
        self.job_store.save_transition(
            None, job, actor=actor.actor_id, reason_code="SKILL_DYNAMIC_AUTHORIZED"
        )
        self.job_store.save_transition(
            job, queued, actor=actor.actor_id, reason_code="SKILL_DYNAMIC_QUEUED"
        )
        return queued

    def task_plan(self, actor: Actor, *, static_task_id: str) -> SkillDynamicTaskPlan:
        require_role(actor, Role.REPORT_READER)
        result = self.platform_repository.get_result(static_task_id)
        if result is None:
            raise LookupError("static Skill task result was not found")
        latest = {
            job.authorization.candidate_id: job
            for job in self.job_store.find_latest_for_task(static_task_id)
            if job.authorization.target_type is TargetType.SKILL
        }
        items: list[SkillDynamicPlanItem] = []
        for candidate in result.evidence.skill_dynamic_candidates:
            preflight = self.preflight(
                actor=actor,
                static_task_id=static_task_id,
                candidate_id=candidate.candidate_id,
            )
            job = latest.get(candidate.candidate_id)
            items.append(
                SkillDynamicPlanItem(
                    candidate_id=candidate.candidate_id,
                    skill_id=candidate.skill_id,
                    execution_mode=candidate.execution_mode,
                    dynamic_need=candidate.dynamic_necessity,
                    preflight=preflight,
                    latest_job_id=job.job_id if job else None,
                    latest_job_status=job.status.value if job else "not_authorized",
                )
            )
        counts: dict[str, int] = {}
        for item in items:
            key = item.preflight.status.value if item.preflight else "unknown"
            counts[key] = counts.get(key, 0) + 1
        return SkillDynamicTaskPlan(
            static_task_id=static_task_id,
            items=tuple(items),
            counts=counts,
        )

    def require_job(self, actor: Actor, job_id: str) -> DynamicJob:
        require_role(actor, Role.REPORT_READER)
        job = self.job_store.get_job(job_id)
        if job is None or job.authorization.target_type is not TargetType.SKILL:
            raise LookupError("Skill dynamic job was not found")
        return job

    def candidate_job(
        self,
        actor: Actor,
        *,
        static_task_id: str,
        candidate_id: str,
    ) -> DynamicCandidateJobState:
        require_role(actor, Role.REPORT_READER)
        self._resolve_candidate(static_task_id, candidate_id)
        job = self.job_store.find_latest(
            static_task_id=static_task_id,
            candidate_id=candidate_id,
        )
        if job is not None and job.authorization.target_type is not TargetType.SKILL:
            job = None
        return DynamicCandidateJobState(
            static_task_id=static_task_id,
            candidate_id=candidate_id,
            state=job.status.value if job else "not_authorized",
            job=job,
        )

    def events(self, actor: Actor, job_id: str) -> tuple[DynamicJobEvent, ...]:
        self.require_job(actor, job_id)
        return self.job_store.list_events(job_id)

    def result(self, actor: Actor, job_id: str) -> SkillDynamicResult:
        self.require_job(actor, job_id)
        result = self.job_store.get_skill_result(job_id)
        if result is None:
            raise LookupError("Skill dynamic result was not found")
        return result

    def cancel(self, actor: Actor, job_id: str) -> DynamicJob:
        require_role(actor, Role.SCAN_OPERATOR)
        job = self.require_job(actor, job_id)
        if job.status not in {DynamicJobStatus.AUTHORIZED, DynamicJobStatus.QUEUED}:
            raise ValueError("only non-running Skill dynamic jobs can be cancelled")
        cancelled = DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.CANCELLED,
                "cleanup_completed": True,
            }
        )
        self.job_store.save_transition(
            job,
            cancelled,
            actor=actor.actor_id,
            reason_code="SKILL_DYNAMIC_CANCELLED_BY_OPERATOR",
        )
        return cancelled

    def _resolve_candidate(
        self,
        static_task_id: str,
        candidate_id: str,
    ) -> tuple[ScanTask, StoredScanResult, SkillDynamicCandidate]:
        task = self.platform_repository.get_task(static_task_id)
        result = self.platform_repository.get_result(static_task_id)
        if task is None or result is None:
            raise LookupError("static Skill task result was not found")
        if task.target_type is not TargetType.SKILL:
            raise ValueError("static task is not a Skill scan")
        if task.detection_mode is not DetectionMode.ENFORCED_GATE or result.decision is None:
            raise ValueError("Skill dynamic execution requires an enforced static Gate decision")
        candidate = next(
            (
                item
                for item in result.evidence.skill_dynamic_candidates
                if item.candidate_id == candidate_id
            ),
            None,
        )
        if candidate is None:
            raise LookupError("Skill dynamic candidate was not found in the static result")
        if candidate.source_sha256 != task.target_hash:
            raise ValueError("Skill dynamic candidate source hash is stale")
        return task, result, candidate
