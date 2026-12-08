"""Pure, fail-closed transitions for local MCP dynamic jobs."""

from __future__ import annotations

from datetime import timedelta

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicAuthorization,
    DynamicJob,
    DynamicJobPurpose,
    DynamicJobStatus,
    DynamicProfile,
    DynamicTransportAttempt,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DYNAMIC_SANDBOX_POLICY_VERSION
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import DynamicTestCandidate
from agentshield.agentguard.security_pipeline.platform.models import utc_now
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillDynamicCandidate,
    SkillExecutionMode,
)


class DynamicJobStateMachine:
    @staticmethod
    def authorize(
        candidate: DynamicTestCandidate,
        *,
        static_task_id: str,
        source_sha256: str,
        source_reference: str,
        scan_result_id: str,
        profiles: tuple[DynamicProfile, ...],
        actor: str,
        purpose: DynamicJobPurpose = DynamicJobPurpose.SECURITY_VALIDATION,
        declared_transport: str | None = None,
        valid_for_seconds: int = 900,
    ) -> DynamicJob:
        if candidate.owner_scope != "server" or not candidate.server_id:
            raise ValueError("candidate requires one exact server owner before authorization")
        if not candidate.repository_id:
            raise ValueError("candidate requires repository ownership before authorization")
        if not profiles:
            raise ValueError("at least one dynamic profile is required")
        now = utc_now()
        authorization_id = stable_id(
            "dynamic_auth",
            static_task_id,
            candidate.candidate_id,
            source_sha256,
            tuple(sorted(item.value for item in profiles)),
            now.isoformat(),
        )
        authorization = DynamicAuthorization(
            authorization_id=authorization_id,
            static_task_id=static_task_id,
            candidate_id=candidate.candidate_id,
            purpose=purpose,
            declared_transport=declared_transport,
            repository_id=candidate.repository_id,
            server_id=candidate.server_id,
            scan_result_id=scan_result_id,
            source_sha256=source_sha256,
            source_reference=source_reference,
            profiles=tuple(dict.fromkeys(profiles)),
            sandbox_policy_version=DYNAMIC_SANDBOX_POLICY_VERSION,
            authorized_by=actor,
            authorized_at=now,
            expires_at=now + timedelta(seconds=valid_for_seconds),
        )
        job_id = stable_id("dynamic_job", authorization_id)
        return DynamicJob(
            job_id=job_id,
            authorization=authorization,
            candidate=candidate,
            status=DynamicJobStatus.AUTHORIZED,
            created_at=now,
            updated_at=now,
        )

    @staticmethod
    def authorize_skill(
        candidate: SkillDynamicCandidate,
        *,
        static_task_id: str,
        source_sha256: str,
        source_reference: str,
        profiles: tuple[DynamicProfile, ...],
        actor: str,
        model_profile_id: str | None,
        command_runtime_image_identity: str | None = None,
        command_fake_tool_bundle_version: str | None = None,
        valid_for_seconds: int = 900,
    ) -> DynamicJob:
        if candidate.source_sha256 != source_sha256:
            raise ValueError("Skill candidate source hash does not match authorization")
        if candidate.static_task_id != static_task_id:
            raise ValueError("Skill candidate static task does not match authorization")
        if not profiles:
            raise ValueError("at least one dynamic profile is required")
        if (
            candidate.execution_mode is SkillExecutionMode.INSTRUCTION_AGENT
            and not model_profile_id
        ):
            raise ValueError("instruction-agent authorization requires a model profile")
        now = utc_now()
        authorization_id = stable_id(
            "dynamic_auth",
            static_task_id,
            candidate.candidate_id,
            source_sha256,
            candidate.execution_mode.value,
            candidate.scenario_profiles,
            tuple(sorted(item.value for item in profiles)),
            now.isoformat(),
        )
        authorization = DynamicAuthorization(
            authorization_id=authorization_id,
            static_task_id=static_task_id,
            candidate_id=candidate.candidate_id,
            target_type=TargetType.SKILL,
            target_id=candidate.skill_id,
            skill_id=candidate.skill_id,
            source_sha256=source_sha256,
            source_reference=source_reference,
            profiles=tuple(dict.fromkeys(profiles)),
            execution_mode=candidate.execution_mode,
            scenario_profile_ids=candidate.scenario_profiles,
            model_profile_id=model_profile_id,
            command_artifact_id=(
                candidate.command_artifact.artifact_id
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                and candidate.command_artifact is not None
                else None
            ),
            decoded_command_hash=(
                candidate.command_artifact.decoded_command_hash
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                and candidate.command_artifact is not None
                else None
            ),
            command_graph_hash=(
                candidate.command_artifact.command_graph_hash
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                and candidate.command_artifact is not None
                else None
            ),
            command_graph_parser_version=(
                candidate.command_artifact.command_graph_parser_version
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                and candidate.command_artifact is not None
                else None
            ),
            runtime_image_identity=(
                command_runtime_image_identity
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                else None
            ),
            fake_tool_bundle_version=(
                command_fake_tool_bundle_version
                if candidate.execution_mode is SkillExecutionMode.COMMAND_IMPACT
                else None
            ),
            sandbox_policy_version=DYNAMIC_SANDBOX_POLICY_VERSION,
            authorized_by=actor,
            authorized_at=now,
            expires_at=now + timedelta(seconds=valid_for_seconds),
        )
        return DynamicJob(
            job_id=stable_id("dynamic_job", authorization_id),
            authorization=authorization,
            candidate=candidate,
            status=DynamicJobStatus.AUTHORIZED,
            created_at=now,
            updated_at=now,
        )

    @staticmethod
    def queue(job: DynamicJob) -> DynamicJob:
        if job.status is not DynamicJobStatus.AUTHORIZED:
            raise ValueError("only authorized dynamic jobs can be queued")
        if job.authorization.expires_at <= utc_now():
            return job.model_copy(
                update={"status": DynamicJobStatus.EXPIRED, "updated_at": utc_now()}
            )
        return job.model_copy(update={"status": DynamicJobStatus.QUEUED, "updated_at": utc_now()})

    @staticmethod
    def prepare(
        job: DynamicJob,
        *,
        worker_id: str,
        actual_source_sha256: str,
    ) -> DynamicJob:
        if job.status not in {DynamicJobStatus.QUEUED, DynamicJobStatus.PREPARING}:
            raise ValueError("only queued dynamic jobs can be prepared")
        if actual_source_sha256 != job.authorization.source_sha256:
            raise ValueError("dynamic source hash no longer matches authorization")
        if job.authorization.expires_at <= utc_now():
            raise PermissionError("dynamic authorization expired before execution")
        return DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.PREPARING,
                "worker_id": worker_id,
                "updated_at": utc_now(),
            }
        )

    @staticmethod
    def start(job: DynamicJob, *, container_id: str) -> DynamicJob:
        if job.status is not DynamicJobStatus.PREPARING:
            raise ValueError("only prepared dynamic jobs can run")
        return DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.RUNNING,
                "container_id": container_id,
                "updated_at": utc_now(),
            }
        )

    @staticmethod
    def collect(job: DynamicJob, *, execution_result_ref: str) -> DynamicJob:
        if job.status is not DynamicJobStatus.RUNNING:
            raise ValueError("only running dynamic jobs can collect evidence")
        return DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.COLLECTING,
                "execution_result_ref": execution_result_ref,
                "updated_at": utc_now(),
            }
        )

    @staticmethod
    def complete(
        job: DynamicJob,
        *,
        evidence_refs: tuple[str, ...],
        result_ref: str,
        new_decision_id: str,
    ) -> DynamicJob:
        if job.status is not DynamicJobStatus.COLLECTING:
            raise ValueError("only collecting dynamic jobs can complete")
        if not evidence_refs or not result_ref:
            raise ValueError("completed dynamic job requires persisted evidence and result")
        if not new_decision_id:
            raise ValueError("completed dynamic job requires a new decision")
        return DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.COMPLETED,
                "evidence_refs": evidence_refs,
                "result_ref": result_ref,
                "new_decision_id": new_decision_id,
                "cleanup_completed": True,
                "updated_at": utc_now(),
            }
        )

    @staticmethod
    def fail(
        job: DynamicJob,
        *,
        reason_code: str,
        reason: str,
        failure_stage: str | None = None,
        cleanup_completed: bool = False,
        transport_attempts: tuple[DynamicTransportAttempt, ...] = (),
    ) -> DynamicJob:
        if job.status in {
            DynamicJobStatus.COMPLETED,
            DynamicJobStatus.FAILED,
            DynamicJobStatus.CANCELLED,
            DynamicJobStatus.EXPIRED,
        }:
            raise ValueError("terminal dynamic job cannot fail again")
        return DynamicJob.model_validate(
            {
                **job.model_dump(mode="python"),
                "status": DynamicJobStatus.FAILED,
                "reason_code": reason_code,
                "failure_reason": reason,
                "failure_stage": failure_stage,
                "analysis_incomplete": True,
                "cleanup_completed": cleanup_completed,
                "transport_attempts": transport_attempts or job.transport_attempts,
                "updated_at": utc_now(),
            }
        )
