"""Command-line entrypoint for the independent MCP dynamic worker."""

from __future__ import annotations

import argparse
import time
from collections.abc import Sequence
from pathlib import Path

from loguru import logger

from agentshield.agentguard.config import Settings
from agentshield.agentguard.security_pipeline.dynamic_runtime.capabilities import detect_runtime_capabilities
from agentshield.agentguard.security_pipeline.dynamic_runtime.process_lock import (
    DynamicWorkerAlreadyRunningError,
    DynamicWorkerProcessLock,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.dynamic_runtime.worker import DynamicMcpWorker
from agentshield.agentguard.security_pipeline.platform.llm import (
    HttpJsonLlmProvider,
    ResolutionAdviceService,
)
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage import SQLitePlatformRepository
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.model_gateway import (
    HttpAgentModelGateway,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.worker import SkillDynamicWorker


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run automatically scheduled MCP source jobs in isolated Docker containers."
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Claim at most one queued job and exit.",
    )
    parser.add_argument(
        "--poll-seconds",
        type=float,
        default=1.0,
        help="Queue polling interval when running continuously.",
    )
    parser.add_argument("--stop-file", type=Path, help="finish current job and stop when this file exists")
    return parser


def _worker(
    settings: Settings,
) -> tuple[
    DynamicMcpWorker,
    SkillDynamicWorker,
    SQLiteDynamicJobStore,
    SQLitePlatformRepository,
]:
    database = settings.plans_v2_database_path.resolve()
    store = SQLiteDynamicJobStore(database)
    repository = SQLitePlatformRepository(database)
    staging = StagedInputStore(
        settings.plans_v2_staging_dir,
        max_upload_bytes=settings.plans_v2_max_upload_bytes,
    )
    llm_provider = (
        HttpJsonLlmProvider(settings.llm_base_url, settings.llm_api_key)
        if settings.llm_base_url and settings.llm_api_key
        else None
    )
    advice = ResolutionAdviceService(
        enabled=settings.llm_advice_enabled,
        data_egress_allowed=settings.llm_data_egress_allowed,
        model=settings.llm_advice_model,
        provider=llm_provider,
        timeout_seconds=settings.llm_advice_timeout_seconds,
    )
    mcp_worker = DynamicMcpWorker(
        job_store=store,
        platform_repository=repository,
        staging=staging,
        workspace_root=settings.plans_v2_dynamic_workspace_dir,
        evidence_root=settings.plans_v2_dynamic_evidence_dir,
        worker_id=settings.plans_v2_dynamic_worker_id,
        package_proxy_url=settings.plans_v2_dynamic_package_proxy_url,
        npm_registry_url=settings.plans_v2_dynamic_npm_registry_url,
        go_proxy_url=settings.plans_v2_dynamic_go_proxy_url,
        advice=advice,
    )
    gateway = (
        HttpAgentModelGateway(
            base_url=settings.skill_agent_base_url,
            api_key=settings.skill_agent_api_key,
            model=settings.skill_agent_model,
            temperature=settings.skill_agent_temperature,
        )
        if settings.skill_agent_harness_enabled
        and settings.skill_agent_base_url
        and settings.skill_agent_api_key
        and settings.skill_agent_model
        else None
    )
    skill_worker = SkillDynamicWorker(
        job_store=store,
        platform_repository=repository,
        staging=staging,
        workspace_root=settings.plans_v2_dynamic_workspace_dir / "skill",
        worker_id=f"{settings.plans_v2_dynamic_worker_id}-skill",
        model_gateway=gateway,
        max_turns=settings.skill_agent_max_turns,
        max_tool_calls=settings.skill_agent_max_tool_calls,
        timeout_seconds=settings.skill_agent_timeout_seconds,
        replicates=settings.skill_agent_replicates,
        advice=advice,
    )
    return mcp_worker, skill_worker, store, repository


def _instruction_agent_available(settings: Settings) -> bool:
    return bool(
        getattr(settings, "skill_agent_harness_enabled", False)
        and getattr(settings, "skill_agent_base_url", None)
        and getattr(settings, "skill_agent_api_key", None)
        and getattr(settings, "skill_agent_model", None)
    )


def _run(
    args: argparse.Namespace,
    settings: Settings,
    *,
    runtime_checked: bool = False,
) -> int:
    if not runtime_checked:
        capabilities = detect_runtime_capabilities()
        if not capabilities.sandbox_available and not _instruction_agent_available(settings):
            logger.error("dynamic MCP worker unavailable: {}", capabilities.reason)
            if capabilities.missing_images:
                logger.error(
                    "missing runtime images: {}",
                    ", ".join(capabilities.missing_images),
                )
            return 2
        if not capabilities.sandbox_available:
            logger.warning(
                "Docker sandbox unavailable: MCP and code Skill jobs remain disabled; "
                "instruction-agent Skill jobs can still run"
            )
    built = _worker(settings)
    if len(built) == 3:  # Compatibility with pre-Skill worker factories.
        worker, store, repository = built
        skill_worker = None
    else:
        worker, skill_worker, store, repository = built
    logger.info(
        "dynamic MCP worker {} started with database {}",
        settings.plans_v2_dynamic_worker_id,
        Path(settings.plans_v2_database_path).resolve(),
    )
    try:
        recovered = worker.recover_interrupted_jobs()
        if skill_worker is not None:
            recovered += skill_worker.recover_interrupted_jobs()
        if recovered:
            logger.warning("recovered {} interrupted dynamic MCP jobs", recovered)
        if args.once:
            result = worker.run_once()
            if result is None and skill_worker is not None:
                result = skill_worker.run_once()
            logger.info(
                "dynamic worker completed one poll: {}",
                result.status.value if result else "queue_empty",
            )
            return 0 if result is None or result.status.value == "completed" else 1
        while True:
            mcp_result = worker.run_once()
            skill_result = skill_worker.run_once() if skill_worker is not None else None
            if args.stop_file is not None and args.stop_file.exists():
                logger.info("dynamic worker received graceful stop request")
                return 0
            if mcp_result is None and skill_result is None:
                time.sleep(args.poll_seconds)
    except KeyboardInterrupt:
        logger.info("dynamic MCP worker stopped")
        return 0
    finally:
        store.close()
        repository.close()


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.poll_seconds <= 0:
        raise SystemExit("--poll-seconds must be positive")
    settings = Settings()
    capabilities = detect_runtime_capabilities()
    if not capabilities.sandbox_available and not _instruction_agent_available(settings):
        logger.error("dynamic MCP worker unavailable: {}", capabilities.reason)
        if capabilities.missing_images:
            logger.error("missing runtime images: {}", ", ".join(capabilities.missing_images))
        return 2
    if not capabilities.sandbox_available:
        logger.warning(
            "Docker sandbox unavailable: MCP and code Skill jobs remain disabled; "
            "instruction-agent Skill jobs can still run"
        )
    database = settings.plans_v2_database_path.resolve()
    lock = DynamicWorkerProcessLock(database.with_name(f"{database.name}.dynamic-worker.lock"))
    try:
        with lock:
            return _run(args, settings, runtime_checked=True)
    except DynamicWorkerAlreadyRunningError:
        logger.error(
            "dynamic worker is already running for database {}; "
            "stop the existing worker before starting another",
            database,
        )
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
