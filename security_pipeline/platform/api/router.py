"""M09 REST API; delegates all detection, scoring, storage, and reporting."""

from __future__ import annotations

from datetime import timedelta
from typing import Annotated, Any
from urllib.parse import urlsplit

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Depends,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import ValidationError

from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.application import DynamicMcpApplication
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicCandidateJobState,
    DynamicJob,
    DynamicJobEvent,
    DynamicPreflight,
    DynamicResult,
    DynamicTaskPlan,
)
from agentshield.agentguard.security_pipeline.input_context import InputContextService
from agentshield.agentguard.security_pipeline.input_context.models import (
    RemoteAuthorization as InputRemoteAuthorization,
)
from agentshield.agentguard.security_pipeline.input_context.models import RemoteTargetRequest
from agentshield.agentguard.security_pipeline.platform.api.schemas import (
    BaselineApprovalRequest,
    RemoteAuthorizationRequest,
    RemoteAuthorizationResponse,
    RemoteScanRequest,
    SkillBatchScanItem,
    SkillBatchScanResponse,
    SkillDynamicAuthorizationRequest,
    StaticScanRequest,
)
from agentshield.agentguard.security_pipeline.platform.application.service import (
    ScanApplicationService,
    TaskNotFoundError,
)
from agentshield.agentguard.security_pipeline.platform.models import (
    Actor,
    AuditTrail,
    HeaderReference,
    QueueName,
    ReportFormat,
    Role,
    ScanTask,
    TaskBudget,
    utc_now,
)
from agentshield.agentguard.security_pipeline.platform.security import (
    AuthorizationNotFoundError,
    PermissionDeniedError,
    RemoteAuthorization,
)
from agentshield.agentguard.security_pipeline.platform.staging import (
    StagedInputStore,
    StagingError,
    TargetHashMismatchError,
)
from agentshield.agentguard.security_pipeline.platform.versions import ExecutableRuleBundleRegistry
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.application import (
    SkillDynamicApplication,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    SkillDynamicPreflight,
    SkillDynamicResult,
    SkillDynamicTaskPlan,
    SkillRuntimeCapabilities,
)


def current_actor(
    x_actor: Annotated[str | None, Header()] = None,
    x_roles: Annotated[str | None, Header()] = None,
) -> Actor:
    if not x_actor or not x_roles:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "authentication_required"},
        )
    try:
        roles = frozenset(Role(item.strip()) for item in x_roles.split(",") if item.strip())
        return Actor(actor_id=x_actor, roles=roles)
    except (ValueError, ValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "invalid_role"},
        ) from exc


ActorDependency = Annotated[Actor, Depends(current_actor)]


def create_router(
    service: ScanApplicationService,
    *,
    prefix: str = "/api/v1",
    staging: StagedInputStore | None = None,
    auto_run: bool = False,
    contexts: InputContextService | None = None,
    dynamic: DynamicMcpApplication | None = None,
    skill_dynamic: SkillDynamicApplication | None = None,
) -> APIRouter:
    router = APIRouter(prefix=prefix)
    context_service = contexts or InputContextService()
    bundle_registry = ExecutableRuleBundleRegistry()

    @router.get("/rule-bundles")
    def rule_bundles(actor: ActorDependency) -> list[dict[str, Any]]:
        if not (actor.has_role(Role.REPORT_READER) or actor.has_role(Role.SCAN_OPERATOR)):
            raise mapped_error(PermissionDeniedError("bundle read permission is required"))
        return [item.model_dump(mode="json") for item in bundle_registry.list()]

    def mapped_error(exc: Exception) -> HTTPException:
        if isinstance(exc, PermissionDeniedError | AuthorizationNotFoundError):
            return HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "permission_denied", "message": str(exc)},
            )
        if isinstance(exc, TaskNotFoundError | LookupError):
            return HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "task_not_found"},
            )
        if isinstance(exc, TargetHashMismatchError):
            return HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "target_hash_mismatch", "message": str(exc)},
            )
        if isinstance(exc, StagingError):
            return HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"code": "input_rejected", "message": str(exc)},
            )
        return HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "request_conflict", "message": str(exc)},
        )

    def require_dynamic() -> DynamicMcpApplication:
        if dynamic is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "dynamic_runtime_unavailable"},
            )
        return dynamic

    def require_skill_dynamic() -> SkillDynamicApplication:
        if skill_dynamic is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "skill_dynamic_runtime_unavailable"},
            )
        return skill_dynamic

    @router.post("/scan/skill", response_model=ScanTask, status_code=status.HTTP_202_ACCEPTED)
    def scan_skill(
        request: StaticScanRequest,
        actor: ActorDependency,
        background: BackgroundTasks,
    ) -> ScanTask:
        staged_reference: str | None = None
        try:
            bundle_registry.resolve(
                request.rule_version,
                target_type=TargetType.SKILL,
                scoring_version=request.scoring_version,
            )
            reference = str(request.source.git_url or request.source.archive_reference)
            target_hash = request.target_hash
            if request.source.git_url is not None and staging is not None:
                staged = staging.stage_url(
                    str(request.source.git_url),
                    target_type=TargetType.SKILL,
                    expected_target_hash=request.target_hash,
                    rule_version=request.rule_version,
                )
                reference = staged.reference
                target_hash = staged.target_hash
                staged_reference = reference
            task = service.submit_static(
                actor=actor,
                target_type=TargetType.SKILL,
                target_hash=target_hash,
                input_reference=reference,
                rule_version=request.rule_version,
                scoring_version=request.scoring_version,
                budget=request.budget,
                detection_mode=request.detection_mode,
            )
            if auto_run:
                background.add_task(service.run_next, QueueName.STATIC)
            return task
        except Exception as exc:
            if staged_reference is not None and staging is not None:
                staging.cleanup(staged_reference)
            raise mapped_error(exc) from exc

    @router.post("/scan/mcp/source", response_model=ScanTask, status_code=status.HTTP_202_ACCEPTED)
    def scan_mcp_source(
        request: StaticScanRequest,
        actor: ActorDependency,
        background: BackgroundTasks,
    ) -> ScanTask:
        staged_reference: str | None = None
        try:
            bundle_registry.resolve(
                request.rule_version,
                target_type=TargetType.MCP_SOURCE,
                scoring_version=request.scoring_version,
            )
            reference = str(request.source.git_url or request.source.archive_reference)
            target_hash = request.target_hash
            if request.source.git_url is not None and staging is not None:
                staged = staging.stage_url(
                    str(request.source.git_url),
                    target_type=TargetType.MCP_SOURCE,
                    expected_target_hash=request.target_hash,
                    rule_version=request.rule_version,
                )
                reference = staged.reference
                target_hash = staged.target_hash
                staged_reference = reference
            task = service.submit_static(
                actor=actor,
                target_type=TargetType.MCP_SOURCE,
                target_hash=target_hash,
                input_reference=reference,
                rule_version=request.rule_version,
                scoring_version=request.scoring_version,
                budget=request.budget,
                detection_mode=request.detection_mode,
            )
            if auto_run:
                background.add_task(service.run_next, QueueName.STATIC)
            return task
        except Exception as exc:
            if staged_reference is not None and staging is not None:
                staging.cleanup(staged_reference)
            raise mapped_error(exc) from exc

    @router.post("/scan/mcp/remote", response_model=ScanTask, status_code=status.HTTP_202_ACCEPTED)
    def scan_mcp_remote(
        request: RemoteScanRequest,
        actor: ActorDependency,
        background: BackgroundTasks,
    ) -> ScanTask:
        try:
            bundle_registry.resolve(
                request.rule_version,
                target_type=TargetType.MCP_REMOTE,
                scoring_version=request.scoring_version,
            )
            task = service.submit_remote(
                actor=actor,
                target_hash=request.target_hash,
                target_url=str(request.url),
                transport=request.transport,
                threat_profile=request.threat_profile,
                header_references=tuple(
                    HeaderReference(name=name, reference=reference)
                    for name, reference in sorted(request.header_references.items())
                ),
                authorization_id=request.authorization_id,
                rule_version=request.rule_version,
                scoring_version=request.scoring_version,
                budget=request.budget,
            )
            if auto_run:
                background.add_task(service.run_next, QueueName.DYNAMIC)
            return task
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.post(
        "/authorizations/remote",
        response_model=RemoteAuthorizationResponse,
        status_code=status.HTTP_201_CREATED,
    )
    def authorize_remote(
        request: RemoteAuthorizationRequest,
        actor: ActorDependency,
    ) -> RemoteAuthorizationResponse:
        now = utc_now()
        raw_url = str(request.url)
        parsed = urlsplit(raw_url)
        if parsed.hostname is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"code": "invalid_remote_url"},
            )
        authorization_id = stable_id(
            "remote_authorization",
            actor.actor_id,
            raw_url,
            request.transport,
            request.threat_profile,
            now.isoformat(),
        )
        expires_at = now + timedelta(seconds=request.valid_for_seconds)
        policy_reference = f"policy://m06/{request.threat_profile}"
        try:
            context, validation = context_service.prepare_remote(
                RemoteTargetRequest(
                    url=raw_url,
                    transport=request.transport.replace("-", "_"),
                    authorization=InputRemoteAuthorization(
                        authorization_id=authorization_id,
                        credential_reference=f"secret://plans-v2/{authorization_id}",
                        header_references={
                            name: f"secret://reference/{canonical_sha256(reference)[:16]}"
                            for name, reference in request.header_references.items()
                        },
                        allowed_hosts=(parsed.hostname,),
                        allowed_path_prefixes=(parsed.path or "/",),
                        valid_from=now - timedelta(seconds=1),
                        valid_until=expires_at,
                    ),
                    threat_profile=request.threat_profile,
                    call_budget=50,
                    safe_mode=True,
                    execution_policy_reference=policy_reference,
                ),
                rule_config_version="mcp-dynamic-rules-1.1.0",
                now=now,
            )
            service.register_remote_authorization(
                actor,
                RemoteAuthorization(
                    authorization_id=authorization_id,
                    target_hash=context.resolved_input.target_hash,
                    target_url_digest=canonical_sha256(validation.normalized_url),
                    approved_by=actor.actor_id,
                    expires_at=expires_at,
                    threat_profile=request.threat_profile,
                    allowed_header_references=tuple(sorted(request.header_references.values())),
                ),
            )
            return RemoteAuthorizationResponse(
                authorization_id=authorization_id,
                target_hash=context.resolved_input.target_hash,
                normalized_url=validation.normalized_url,
                transport=request.transport,
                threat_profile=request.threat_profile,
                expires_at=expires_at,
            )
        except Exception as exc:
            raise mapped_error(exc) from exc

    def submit_upload(
        *,
        target_type: TargetType,
        upload: UploadFile,
        target_hash: str,
        rule_version: str,
        scoring_version: str,
        detection_mode: DetectionMode,
        actor: Actor,
        background: BackgroundTasks,
    ) -> ScanTask:
        if staging is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "upload_staging_unavailable"},
            )
        staged_reference: str | None = None
        try:
            bundle_registry.resolve(
                rule_version,
                target_type=target_type,
                scoring_version=scoring_version,
            )
            staged = staging.stage_upload(
                upload.file,
                upload.filename or "",
                target_type=target_type,
                expected_upload_hash=target_hash,
                rule_version=rule_version,
            )
            staged_reference = staged.reference
            task = service.submit_static(
                actor=actor,
                target_type=target_type,
                target_hash=staged.target_hash,
                input_reference=staged.reference,
                rule_version=rule_version,
                scoring_version=scoring_version,
                budget=TaskBudget(),
                detection_mode=detection_mode,
            )
            if auto_run:
                background.add_task(service.run_next, QueueName.STATIC)
            return task
        except HTTPException:
            raise
        except Exception as exc:
            if staged_reference is not None:
                staging.cleanup(staged_reference)
            raise mapped_error(exc) from exc
        finally:
            upload.file.close()

    def run_static_batch(task_count: int) -> None:
        for _ in range(task_count):
            service.run_next(QueueName.STATIC)

    @router.post(
        "/scan/skill/upload",
        response_model=ScanTask,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def scan_skill_upload(
        background: BackgroundTasks,
        actor: ActorDependency,
        file: Annotated[UploadFile, File()],
        target_hash: Annotated[str, Form(pattern=r"^[a-f0-9]{64}$")],
        rule_version: Annotated[str, Form(min_length=1)],
        scoring_version: Annotated[str, Form(min_length=1)],
        detection_mode: Annotated[DetectionMode, Form()] = DetectionMode.ENFORCED_GATE,
    ) -> ScanTask:
        return submit_upload(
            target_type=TargetType.SKILL,
            upload=file,
            target_hash=target_hash,
            rule_version=rule_version,
            scoring_version=scoring_version,
            detection_mode=detection_mode,
            actor=actor,
            background=background,
        )

    @router.post(
        "/scan/skill/batch-upload",
        response_model=SkillBatchScanResponse,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def scan_skill_batch_upload(
        background: BackgroundTasks,
        actor: ActorDependency,
        files: Annotated[list[UploadFile], File()],
        target_hashes: Annotated[list[str], Form()],
        rule_version: Annotated[str, Form(min_length=1)],
        scoring_version: Annotated[str, Form(min_length=1)],
        detection_mode: Annotated[DetectionMode, Form()] = DetectionMode.ENFORCED_GATE,
    ) -> SkillBatchScanResponse:
        if staging is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail={"code": "upload_staging_unavailable"},
            )
        if not actor.has_role(Role.SCAN_OPERATOR):
            raise mapped_error(PermissionDeniedError("scan operator role is required"))
        bundle_registry.resolve(
            rule_version,
            target_type=TargetType.SKILL,
            scoring_version=scoring_version,
        )
        if not files or len(files) > 50:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "code": "invalid_batch_size",
                    "message": "batch must contain between 1 and 50 SKILL.md files",
                },
            )
        if len(files) != len(target_hashes):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "code": "batch_hash_count_mismatch",
                    "message": "one SHA-256 upload hash is required for each file",
                },
            )
        if any(
            len(digest) != 64
            or digest != digest.casefold()
            or any(character not in "0123456789abcdef" for character in digest)
            for digest in target_hashes
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={
                    "code": "invalid_upload_hash",
                    "message": "batch upload hashes must be 64 lowercase hexadecimal characters",
                },
            )

        items: list[SkillBatchScanItem] = []
        accepted_count = 0
        seen_hashes: set[str] = set()
        try:
            for index, (upload, upload_hash) in enumerate(zip(files, target_hashes, strict=True)):
                filename = upload.filename or ""
                if upload_hash in seen_hashes:
                    items.append(
                        SkillBatchScanItem(
                            index=index,
                            filename=filename or "SKILL.md",
                            upload_hash=upload_hash,
                            accepted=False,
                            error_code="duplicate_upload",
                            error_message="the same SKILL.md content already exists in this batch",
                        )
                    )
                    continue
                seen_hashes.add(upload_hash)
                if filename.casefold() != "skill.md":
                    items.append(
                        SkillBatchScanItem(
                            index=index,
                            filename=filename or "unnamed",
                            upload_hash=upload_hash,
                            accepted=False,
                            error_code="invalid_skill_filename",
                            error_message="batch entries must be named SKILL.md",
                        )
                    )
                    continue
                staged_reference: str | None = None
                try:
                    staged = staging.stage_upload(
                        upload.file,
                        filename,
                        target_type=TargetType.SKILL,
                        expected_upload_hash=upload_hash,
                        rule_version=rule_version,
                    )
                    staged_reference = staged.reference
                    task = service.submit_static(
                        actor=actor,
                        target_type=TargetType.SKILL,
                        target_hash=staged.target_hash,
                        input_reference=staged.reference,
                        rule_version=rule_version,
                        scoring_version=scoring_version,
                        budget=TaskBudget(),
                        detection_mode=detection_mode,
                    )
                    accepted_count += 1
                    items.append(
                        SkillBatchScanItem(
                            index=index,
                            filename=filename,
                            upload_hash=upload_hash,
                            accepted=True,
                            task=task,
                        )
                    )
                except Exception as exc:
                    if staged_reference is not None:
                        staging.cleanup(staged_reference)
                    mapped = mapped_error(exc)
                    detail: dict[str, Any] = (
                        mapped.detail if isinstance(mapped.detail, dict) else {}
                    )
                    items.append(
                        SkillBatchScanItem(
                            index=index,
                            filename=filename,
                            upload_hash=upload_hash,
                            accepted=False,
                            error_code=str(detail.get("code", "input_rejected")),
                            error_message=str(detail.get("message", str(exc))),
                        )
                    )
        finally:
            for upload in files:
                upload.file.close()

        if auto_run and accepted_count:
            background.add_task(run_static_batch, accepted_count)
        batch_digest = canonical_sha256(
            {
                "actor": actor.actor_id,
                "items": tuple(
                    (
                        item.index,
                        item.upload_hash,
                        item.task.task_id if item.task else item.error_code,
                    )
                    for item in items
                ),
            }
        )
        return SkillBatchScanResponse(
            batch_id=f"batch_{batch_digest[:24]}",
            total_count=len(items),
            accepted_count=accepted_count,
            rejected_count=len(items) - accepted_count,
            items=tuple(items),
        )

    @router.post(
        "/scan/mcp/source/upload",
        response_model=ScanTask,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def scan_mcp_source_upload(
        background: BackgroundTasks,
        actor: ActorDependency,
        file: Annotated[UploadFile, File()],
        target_hash: Annotated[str, Form(pattern=r"^[a-f0-9]{64}$")],
        rule_version: Annotated[str, Form(min_length=1)],
        scoring_version: Annotated[str, Form(min_length=1)],
        detection_mode: Annotated[DetectionMode, Form()] = DetectionMode.ENFORCED_GATE,
    ) -> ScanTask:
        return submit_upload(
            target_type=TargetType.MCP_SOURCE,
            upload=file,
            target_hash=target_hash,
            rule_version=rule_version,
            scoring_version=scoring_version,
            detection_mode=detection_mode,
            actor=actor,
            background=background,
        )

    @router.get("/tasks/{task_id}", response_model=ScanTask)
    def task_status(task_id: str, actor: ActorDependency) -> ScanTask:
        if not (actor.has_role(Role.REPORT_READER) or actor.has_role(Role.SCAN_OPERATOR)):
            raise mapped_error(PermissionDeniedError("task read permission is required"))
        try:
            return service.require_task(task_id)
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/tasks/{task_id}/findings")
    def task_findings(task_id: str, actor: ActorDependency) -> list[Any]:
        try:
            return [
                item.model_dump(mode="json")
                for item in service.findings(actor, task_id)
                if hasattr(item, "model_dump")
            ]
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/tasks/{task_id}/report", response_model=None)
    def task_report(
        task_id: str,
        actor: ActorDependency,
        format_: Annotated[ReportFormat, Query(alias="format")] = ReportFormat.JSON,
    ) -> Response:
        try:
            rendered = service.report(actor, task_id, format_)
        except Exception as exc:
            raise mapped_error(exc) from exc
        if format_ is ReportFormat.JSON:
            return JSONResponse(rendered)
        if format_ is ReportFormat.SARIF:
            return JSONResponse(rendered, media_type="application/sarif+json")
        return PlainTextResponse(rendered, media_type="text/markdown")

    @router.get("/tasks/{task_id}/audit-trail", response_model=AuditTrail)
    def task_audit_trail(task_id: str, actor: ActorDependency) -> AuditTrail:
        try:
            return service.audit_trail(actor, task_id)
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/tasks/{task_id}/dynamic-evidence")
    def dynamic_evidence(task_id: str, actor: ActorDependency) -> list[Any]:
        try:
            return [
                item.model_dump(mode="json")
                for item in service.sensitive_dynamic_evidence(actor, task_id)
                if hasattr(item, "model_dump")
            ]
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/tasks/{task_id}/gate")
    def policy_gate(task_id: str, actor: ActorDependency) -> dict[str, Any]:
        try:
            return service.evaluate_gate(actor, task_id).model_dump(mode="json")
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.post("/baselines/{baseline_id}/approve")
    def approve_baseline(
        baseline_id: str,
        request: BaselineApprovalRequest,
        actor: ActorDependency,
    ) -> dict[str, Any]:
        if baseline_id != request.approval.baseline.baseline_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={"code": "baseline_id_mismatch"},
            )
        try:
            return service.approve_baseline(
                actor,
                request.approval,
                current_target_hash=request.current_target_hash,
                current_rule_version=request.current_rule_version,
            ).model_dump(mode="json")
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/runtime/capabilities")
    def runtime_capabilities(actor: ActorDependency) -> dict[str, Any]:
        try:
            return require_dynamic().capabilities(actor).model_dump(mode="json")
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/dynamic-candidates/{candidate_id}/preflight",
        response_model=DynamicPreflight,
    )
    def preflight_dynamic_candidate(
        candidate_id: str,
        static_task_id: Annotated[str, Query(pattern=r"^task_[a-f0-9]{24}$")],
        actor: ActorDependency,
    ) -> DynamicPreflight:
        try:
            return require_dynamic().preflight(
                actor=actor,
                static_task_id=static_task_id,
                candidate_id=candidate_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/dynamic-jobs/{job_id}", response_model=DynamicJob)
    def dynamic_job(job_id: str, actor: ActorDependency) -> DynamicJob:
        try:
            return require_dynamic().require_job(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/dynamic-candidates/{candidate_id}/job",
        response_model=DynamicCandidateJobState,
    )
    def dynamic_candidate_job(
        candidate_id: str,
        static_task_id: Annotated[str, Query(pattern=r"^task_[a-f0-9]{24}$")],
        actor: ActorDependency,
    ) -> DynamicCandidateJobState:
        try:
            return require_dynamic().candidate_job(
                actor,
                static_task_id=static_task_id,
                candidate_id=candidate_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/tasks/{static_task_id}/dynamic-plan",
        response_model=DynamicTaskPlan,
    )
    def task_dynamic_plan(
        static_task_id: str,
        actor: ActorDependency,
    ) -> DynamicTaskPlan:
        try:
            return require_dynamic().task_plan(
                actor,
                static_task_id=static_task_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/tasks/{static_task_id}/dynamic-jobs",
        response_model=dict[str, DynamicJob],
    )
    def task_dynamic_jobs(
        static_task_id: str,
        actor: ActorDependency,
    ) -> dict[str, DynamicJob]:
        try:
            return require_dynamic().task_candidate_jobs(
                actor,
                static_task_id=static_task_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/dynamic-jobs/{job_id}/events",
        response_model=tuple[DynamicJobEvent, ...],
    )
    def dynamic_job_events(
        job_id: str,
        actor: ActorDependency,
    ) -> tuple[DynamicJobEvent, ...]:
        try:
            return require_dynamic().events(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/dynamic-jobs/{job_id}/result", response_model=DynamicResult)
    def dynamic_job_result(job_id: str, actor: ActorDependency) -> DynamicResult:
        try:
            return require_dynamic().result(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.post("/dynamic-jobs/{job_id}/cancel", response_model=DynamicJob)
    def cancel_dynamic_job(job_id: str, actor: ActorDependency) -> DynamicJob:
        try:
            return require_dynamic().cancel(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/skill-dynamic-candidates/{candidate_id}/preflight",
        response_model=SkillDynamicPreflight,
    )
    def preflight_skill_dynamic_candidate(
        candidate_id: str,
        static_task_id: Annotated[str, Query(pattern=r"^task_[a-f0-9]{24}$")],
        actor: ActorDependency,
    ) -> SkillDynamicPreflight:
        try:
            return require_skill_dynamic().preflight(
                actor=actor,
                static_task_id=static_task_id,
                candidate_id=candidate_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/skill-dynamic/runtime/capabilities",
        response_model=SkillRuntimeCapabilities,
    )
    def skill_dynamic_runtime_capabilities(
        actor: ActorDependency,
    ) -> SkillRuntimeCapabilities:
        try:
            return require_skill_dynamic().capabilities(actor)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.post(
        "/skill-dynamic-candidates/{candidate_id}/authorize",
        response_model=DynamicJob,
        status_code=status.HTTP_202_ACCEPTED,
    )
    def authorize_skill_dynamic_candidate(
        candidate_id: str,
        request: SkillDynamicAuthorizationRequest,
        actor: ActorDependency,
    ) -> DynamicJob:
        try:
            return require_skill_dynamic().authorize(
                actor=actor,
                static_task_id=request.static_task_id,
                candidate_id=candidate_id,
                valid_for_seconds=request.valid_for_seconds,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/skill-dynamic-candidates/{candidate_id}/job",
        response_model=DynamicCandidateJobState,
    )
    def skill_dynamic_candidate_job(
        candidate_id: str,
        static_task_id: Annotated[str, Query(pattern=r"^task_[a-f0-9]{24}$")],
        actor: ActorDependency,
    ) -> DynamicCandidateJobState:
        try:
            return require_skill_dynamic().candidate_job(
                actor,
                static_task_id=static_task_id,
                candidate_id=candidate_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/tasks/{static_task_id}/skill-dynamic-plan",
        response_model=SkillDynamicTaskPlan,
    )
    def task_skill_dynamic_plan(
        static_task_id: str,
        actor: ActorDependency,
    ) -> SkillDynamicTaskPlan:
        try:
            return require_skill_dynamic().task_plan(
                actor,
                static_task_id=static_task_id,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get("/skill-dynamic-jobs/{job_id}", response_model=DynamicJob)
    def skill_dynamic_job(job_id: str, actor: ActorDependency) -> DynamicJob:
        try:
            return require_skill_dynamic().require_job(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/skill-dynamic-jobs/{job_id}/events",
        response_model=tuple[DynamicJobEvent, ...],
    )
    def skill_dynamic_job_events(
        job_id: str,
        actor: ActorDependency,
    ) -> tuple[DynamicJobEvent, ...]:
        try:
            return require_skill_dynamic().events(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.get(
        "/skill-dynamic-jobs/{job_id}/result",
        response_model=SkillDynamicResult,
    )
    def skill_dynamic_job_result(
        job_id: str,
        actor: ActorDependency,
    ) -> SkillDynamicResult:
        try:
            return require_skill_dynamic().result(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    @router.post("/skill-dynamic-jobs/{job_id}/cancel", response_model=DynamicJob)
    def cancel_skill_dynamic_job(
        job_id: str,
        actor: ActorDependency,
    ) -> DynamicJob:
        try:
            return require_skill_dynamic().cancel(actor, job_id)
        except HTTPException:
            raise
        except Exception as exc:
            raise mapped_error(exc) from exc

    return router
