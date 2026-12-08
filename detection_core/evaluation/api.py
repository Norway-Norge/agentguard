"""FastAPI routes for benchmark evaluation and report export."""

from __future__ import annotations

import json
from typing import Annotated, Literal

import yaml  # type: ignore[import-untyped]
from fastapi import APIRouter, File, Form, HTTPException, Query, UploadFile, status
from fastapi.responses import JSONResponse, PlainTextResponse, Response

from agentshield.agentguard.detection_core.evaluation.models import (
    BenchmarkManifest,
    CandidateWaiver,
    EvaluationRequest,
    EvaluationRun,
)
from agentshield.agentguard.detection_core.evaluation.service import (
    AssetRiskEvaluationService,
    EvaluationIncompleteError,
    EvaluationNotFoundError,
    render_csv,
    render_markdown,
)
from agentshield.agentguard.security_pipeline.platform.api.router import ActorDependency
from agentshield.agentguard.security_pipeline.platform.models import Actor, Role


def create_evaluation_router(
    service: AssetRiskEvaluationService,
    *,
    prefix: str = "/api/v1/evaluations",
) -> APIRouter:
    router = APIRouter(prefix=prefix, tags=["evaluations"])

    def require_reader(actor: Actor) -> None:
        if not (actor.has_role(Role.REPORT_READER) or actor.has_role(Role.SCAN_OPERATOR)):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "evaluation_read_permission_required"},
            )

    def require_operator(actor: Actor) -> None:
        if not actor.has_role(Role.SCAN_OPERATOR):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "evaluation_operator_permission_required"},
            )

    @router.post("", response_model=EvaluationRun, status_code=status.HTTP_201_CREATED)
    def create_evaluation(request: EvaluationRequest, actor: ActorDependency) -> EvaluationRun:
        require_operator(actor)
        return service.create_or_refresh(request)

    @router.post(
        "/from-manifest",
        response_model=EvaluationRun,
        status_code=status.HTTP_201_CREATED,
    )
    async def create_evaluation_from_manifest(
        actor: ActorDependency,
        manifest: Annotated[UploadFile, File()],
        skill_task_bindings: Annotated[str, Form()],
        mcp_repository_task_id: Annotated[str, Form()],
        prediction_policy_version: Annotated[str, Form()] = "asset-risk-policy-1.1.0",
        candidate_waivers: Annotated[str, Form()] = "[]",
    ) -> EvaluationRun:
        require_operator(actor)
        raw = await manifest.read(1_000_001)
        await manifest.close()
        if len(raw) > 1_000_000:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail={"code": "evaluation_manifest_too_large"},
            )
        try:
            text = raw.decode("utf-8")
            payload = (
                json.loads(text)
                if (manifest.filename or "").casefold().endswith(".json")
                else yaml.safe_load(text)
            )
            request = EvaluationRequest(
                manifest=BenchmarkManifest.model_validate(payload),
                skill_task_bindings=json.loads(skill_task_bindings),
                mcp_repository_task_id=mcp_repository_task_id,
                prediction_policy_version=prediction_policy_version,
                candidate_waivers=tuple(
                    CandidateWaiver.model_validate(item)
                    for item in json.loads(candidate_waivers)
                ),
            )
        except (UnicodeDecodeError, ValueError, TypeError, yaml.YAMLError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail={"code": "invalid_evaluation_manifest", "message": str(exc)},
            ) from exc
        return service.create_or_refresh(request)

    @router.get("", response_model=tuple[EvaluationRun, ...])
    def list_evaluations(actor: ActorDependency) -> tuple[EvaluationRun, ...]:
        require_reader(actor)
        return service.list()

    @router.get("/{evaluation_id}", response_model=EvaluationRun)
    def get_evaluation(evaluation_id: str, actor: ActorDependency) -> EvaluationRun:
        require_reader(actor)
        try:
            return service.require(evaluation_id)
        except EvaluationNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "evaluation_not_found"},
            ) from exc

    @router.post("/{evaluation_id}/refresh", response_model=EvaluationRun)
    def refresh_evaluation(evaluation_id: str, actor: ActorDependency) -> EvaluationRun:
        require_operator(actor)
        try:
            stored = service.require(evaluation_id)
        except EvaluationNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "evaluation_not_found"},
            ) from exc
        return service.create_or_refresh(stored.request)

    @router.post("/{evaluation_id}/finalize", response_model=EvaluationRun)
    def finalize_evaluation(evaluation_id: str, actor: ActorDependency) -> EvaluationRun:
        require_operator(actor)
        try:
            return service.finalize(evaluation_id)
        except EvaluationNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "evaluation_not_found"},
            ) from exc
        except EvaluationIncompleteError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail={
                    "code": "evaluation_incomplete",
                    "blocking_reasons": exc.run.report.blocking_reasons,
                    "evaluation": exc.run.model_dump(mode="json"),
                },
            ) from exc

    @router.get("/{evaluation_id}/report")
    def evaluation_report(
        evaluation_id: str,
        actor: ActorDependency,
        format_: Annotated[
            Literal["json", "csv", "markdown"],
            Query(alias="format"),
        ] = "json",
    ) -> Response:
        require_reader(actor)
        try:
            report = service.require(evaluation_id).report
        except EvaluationNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail={"code": "evaluation_not_found"},
            ) from exc
        if format_ == "json":
            return JSONResponse(report.model_dump(mode="json"))
        if format_ == "csv":
            return PlainTextResponse(render_csv(report), media_type="text/csv")
        return PlainTextResponse(render_markdown(report), media_type="text/markdown")

    return router
