"""Standalone FastAPI application for the Skill and MCP detection repository."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass

import uvicorn
from fastapi import APIRouter, FastAPI

from agentshield.agentguard.config import Settings, get_settings
from agentshield.agentguard.detection_core.evaluation.api import create_evaluation_router
from agentshield.agentguard.detection_core.evaluation.service import AssetRiskEvaluationService
from agentshield.agentguard.detection_core.evaluation.storage import SQLiteEvaluationRepository
from agentshield.agentguard.security_pipeline.platform.runtime import PlansV2Runtime, build_plans_v2_runtime
from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT, validate_rule_bundle


@dataclass
class DetectionApiRuntime:
    """AgentGuard API resources shared by standalone and Control hosting."""

    settings: Settings
    runtime: PlansV2Runtime
    evaluation_repository: SQLiteEvaluationRepository
    evaluation_service: AssetRiskEvaluationService
    routers: tuple[APIRouter, ...]

    def close(self) -> None:
        self.evaluation_repository.close()
        self.runtime.close()


def _build_runtime(settings: Settings, *, api_prefix: str) -> PlansV2Runtime:
    os.environ.setdefault("AGENTGUARD_RULES_ROOT", str(BUILTIN_RULE_ROOT))
    validate_rule_bundle(BUILTIN_RULE_ROOT)
    return build_plans_v2_runtime(
        database_path=settings.plans_v2_database_path,
        staging_root=settings.plans_v2_staging_dir,
        workspace_root=settings.plans_v2_workspace_dir,
        max_upload_bytes=settings.plans_v2_max_upload_bytes,
        api_prefix=api_prefix,
        llm_base_url=settings.llm_base_url,
        llm_api_key=settings.llm_api_key,
        llm_data_egress_allowed=settings.llm_data_egress_allowed,
        llm_review_enabled=settings.llm_review_enabled,
        llm_review_model=settings.llm_review_model,
        llm_review_timeout_seconds=settings.llm_review_timeout_seconds,
        llm_review_max_findings_per_batch=settings.llm_review_max_findings_per_batch,
        llm_review_max_prompt_tokens=settings.llm_review_max_prompt_tokens,
        llm_review_max_concurrent_batches=settings.llm_review_max_concurrent_batches,
        llm_max_output_tokens=settings.llm_max_output_tokens,
        llm_advice_enabled=settings.llm_advice_enabled,
        llm_advice_model=settings.llm_advice_model,
        llm_advice_timeout_seconds=settings.llm_advice_timeout_seconds,
        dynamic_package_proxy_url=settings.plans_v2_dynamic_package_proxy_url,
        dynamic_npm_registry_url=settings.plans_v2_dynamic_npm_registry_url,
        dynamic_go_proxy_url=settings.plans_v2_dynamic_go_proxy_url,
        skill_dynamic_enabled=settings.skill_dynamic_enabled,
        skill_agent_harness_enabled=settings.skill_agent_harness_enabled,
        skill_agent_provider=settings.skill_agent_provider,
        skill_agent_model=settings.skill_agent_model,
        skill_agent_base_url=settings.skill_agent_base_url,
        skill_agent_api_key=settings.skill_agent_api_key,
    )


def build_detection_api(
    settings: Settings,
    *,
    api_prefix: str = "/api/v1",
) -> DetectionApiRuntime:
    """Build governed detection routes and their owned persistent resources."""

    runtime = _build_runtime(settings, api_prefix=api_prefix)
    evaluation_repository = SQLiteEvaluationRepository(
        settings.plans_v2_database_path.resolve()
    )
    evaluation_service = AssetRiskEvaluationService(
        platform_repository=runtime.repository,
        dynamic_job_store=runtime.dynamic_job_store,
        evaluation_repository=evaluation_repository,
    )
    return DetectionApiRuntime(
        settings=settings,
        runtime=runtime,
        evaluation_repository=evaluation_repository,
        evaluation_service=evaluation_service,
        routers=(
            runtime.router,
            create_evaluation_router(
                evaluation_service,
                prefix=f"{api_prefix}/evaluations",
            ),
        ),
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create the standalone API without importing the legacy AgentGuard platform."""

    resolved = get_settings() if settings is None else settings
    detection = build_detection_api(resolved)

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        application.state.plans_v2 = detection.runtime
        try:
            yield
        finally:
            detection.close()

    application = FastAPI(
        title="AgentGuard Detection Repository",
        version="0.1.0",
        lifespan=lifespan,
    )
    for router in detection.routers:
        application.include_router(router)
    application.state.asset_risk_evaluation = detection.evaluation_service

    @application.get("/health", tags=["health"])
    @application.get("/health/live", tags=["health"])
    async def live() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/health/ready", tags=["health"])
    async def ready() -> dict[str, str]:
        return {"status": "ready", "plans_v2": "ready"}

    return application


def run() -> None:
    """Run the standalone API using environment-backed settings."""

    settings = get_settings()
    uvicorn.run(
        create_app(settings),
        host=settings.api_host,
        port=settings.api_port,
        reload=False,
    )


if __name__ == "__main__":
    run()
