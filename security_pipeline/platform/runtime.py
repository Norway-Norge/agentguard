"""Composition root for the executable plans-v2 API and workers."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from fastapi import APIRouter

from agentshield.agentguard.security_pipeline.dynamic_runtime.application import DynamicMcpApplication
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.platform.api import create_router
from agentshield.agentguard.security_pipeline.platform.application import ScanApplicationService
from agentshield.agentguard.security_pipeline.platform.executors import DynamicScanExecutor, StaticScanExecutor
from agentshield.agentguard.security_pipeline.platform.llm import (
    DetectionReviewService,
    HttpJsonLlmProvider,
    ResolutionAdviceService,
    SecurityKeyPointsAnalysisService,
)
from agentshield.agentguard.security_pipeline.platform.security import AuthorizationRegistry
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage import SQLitePlatformRepository
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.application import (
    SkillDynamicApplication,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.preflight import (
    SkillDynamicPreflightService,
)


@dataclass
class PlansV2Runtime:
    service: ScanApplicationService
    repository: SQLitePlatformRepository
    staging: StagedInputStore
    dynamic_executor: DynamicScanExecutor
    dynamic_mcp: DynamicMcpApplication
    dynamic_skill: SkillDynamicApplication
    dynamic_job_store: SQLiteDynamicJobStore
    router: APIRouter

    def close(self) -> None:
        self.dynamic_executor.close()
        self.dynamic_job_store.close()
        self.repository.close()


def build_plans_v2_runtime(
    *,
    database_path: Path,
    staging_root: Path,
    workspace_root: Path,
    max_upload_bytes: int,
    api_prefix: str = "/api/v1",
    llm_base_url: str | None = None,
    llm_api_key: str | None = None,
    llm_data_egress_allowed: bool = False,
    llm_review_enabled: bool = False,
    llm_review_model: str | None = None,
    llm_review_timeout_seconds: float = 20.0,
    llm_review_max_findings_per_batch: int = 8,
    llm_review_max_prompt_tokens: int = 48_000,
    llm_review_max_concurrent_batches: int = 3,
    llm_max_output_tokens: int | None = None,
    llm_advice_enabled: bool = False,
    llm_advice_model: str | None = None,
    llm_advice_timeout_seconds: float = 20.0,
    dynamic_package_proxy_url: str | None = None,
    dynamic_npm_registry_url: str | None = None,
    dynamic_go_proxy_url: str | None = None,
    retain_mcp_source_for_compatibility: bool = False,
    skill_dynamic_enabled: bool = False,
    skill_agent_harness_enabled: bool = False,
    skill_agent_provider: str | None = None,
    skill_agent_model: str | None = None,
    skill_agent_base_url: str | None = None,
    skill_agent_api_key: str | None = None,
) -> PlansV2Runtime:
    database_path = database_path.resolve()
    database_path.parent.mkdir(parents=True, exist_ok=True)
    staging = StagedInputStore(
        staging_root,
        max_upload_bytes=max_upload_bytes,
    )
    repository = SQLitePlatformRepository(database_path)
    dynamic_job_store = SQLiteDynamicJobStore(database_path)
    provider = (
        HttpJsonLlmProvider(
            llm_base_url,
            llm_api_key,
            max_output_tokens=llm_max_output_tokens,
        )
        if llm_base_url and llm_api_key
        else None
    )
    reviewer = DetectionReviewService(
        enabled=llm_review_enabled,
        data_egress_allowed=llm_data_egress_allowed,
        model=llm_review_model,
        provider=provider,
        timeout_seconds=llm_review_timeout_seconds,
        max_findings_per_batch=llm_review_max_findings_per_batch,
        max_prompt_tokens=llm_review_max_prompt_tokens,
        max_concurrent_batches=llm_review_max_concurrent_batches,
    )
    advice = ResolutionAdviceService(
        enabled=llm_advice_enabled,
        data_egress_allowed=llm_data_egress_allowed,
        model=llm_advice_model,
        provider=provider,
        timeout_seconds=llm_advice_timeout_seconds,
    )
    security_analysis = SecurityKeyPointsAnalysisService(
        enabled=llm_review_enabled or llm_advice_enabled,
        data_egress_allowed=llm_data_egress_allowed,
        model=llm_review_model or llm_advice_model,
        provider=provider,
        timeout_seconds=(
            llm_review_timeout_seconds
            if llm_review_model
            else llm_advice_timeout_seconds
        ),
        max_prompt_tokens=min(llm_review_max_prompt_tokens, 12_000),
    )
    executor = StaticScanExecutor(
        staging,
        workspace_root,
        reviewer=reviewer,
        advice=advice,
        security_analysis=security_analysis,
        retain_mcp_source_for_compatibility=retain_mcp_source_for_compatibility,
    )
    authorizations = AuthorizationRegistry()
    dynamic_executor = DynamicScanExecutor(
        authorizations,
        reviewer=reviewer,
        advice=advice,
        security_analysis=security_analysis,
    )
    service = ScanApplicationService(
        repository=repository,
        authorizations=authorizations,
        static_executor=executor,
        dynamic_executor=dynamic_executor,
    )
    dynamic_mcp = DynamicMcpApplication(
        platform_repository=repository,
        job_store=dynamic_job_store,
        staging=staging,
        package_proxy_url=dynamic_package_proxy_url,
        npm_registry_url=dynamic_npm_registry_url,
        go_proxy_url=dynamic_go_proxy_url,
    )
    service.set_static_completed_hook(dynamic_mcp.schedule_after_static)
    dynamic_skill = SkillDynamicApplication(
        platform_repository=repository,
        job_store=dynamic_job_store,
        staging=staging,
        preflight_service=SkillDynamicPreflightService(
            skill_dynamic_enabled=skill_dynamic_enabled,
            harness_enabled=skill_agent_harness_enabled,
            model_provider=skill_agent_provider,
            model=skill_agent_model,
            model_base_url=skill_agent_base_url,
            model_api_key_configured=bool(skill_agent_api_key),
        ),
    )
    return PlansV2Runtime(
        service=service,
        repository=repository,
        staging=staging,
        dynamic_executor=dynamic_executor,
        dynamic_mcp=dynamic_mcp,
        dynamic_skill=dynamic_skill,
        dynamic_job_store=dynamic_job_store,
        router=create_router(
            service,
            prefix=api_prefix,
            staging=staging,
            auto_run=True,
            dynamic=dynamic_mcp,
            skill_dynamic=dynamic_skill,
        ),
    )
