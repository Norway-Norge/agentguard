"""Automatic post-static MCP dynamic scheduling and query service."""

from __future__ import annotations

from pathlib import Path
from threading import Lock

from loguru import logger

from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.common.enums import DetectionMode, TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.capabilities import (
    CachedRuntimeCapabilityProbe,
    RuntimeCapabilities,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.dependencies import ContainerDependencyBuilder
from agentshield.agentguard.security_pipeline.dynamic_runtime.entrypoint import (
    ExecutionContractKind,
    McpTransport,
    resolve_entrypoint,
    resolve_entrypoint_candidates,
    resolve_execution_contract,
    resolve_transport,
    scanner_adapter_eligible,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    DynamicCandidateJobState,
    DynamicEntrypointVariant,
    DynamicJob,
    DynamicJobEvent,
    DynamicJobPurpose,
    DynamicJobStatus,
    DynamicNeed,
    DynamicPlanItem,
    DynamicPreflight,
    DynamicPreflightStatus,
    DynamicProfile,
    DynamicResult,
    DynamicTaskPlan,
    ExecutionEligibility,
    TransportProofLevel,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DYNAMIC_SANDBOX_POLICY_VERSION
from agentshield.agentguard.security_pipeline.dynamic_runtime.state_machine import DynamicJobStateMachine
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    DynamicTestCandidate,
    DynamicTestKind,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import McpRepositoryScanReport
from agentshield.agentguard.security_pipeline.platform.models import Actor, Role, ScanTask, StoredScanResult
from agentshield.agentguard.security_pipeline.platform.security import require_role
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository

_PROFILE_BY_KIND: dict[DynamicTestKind, DynamicProfile] = {
    DynamicTestKind.COMMAND: DynamicProfile.COMMAND_EXECUTION,
    DynamicTestKind.PATH: DynamicProfile.FILESYSTEM,
    DynamicTestKind.SSRF: DynamicProfile.NETWORK,
    DynamicTestKind.SQL: DynamicProfile.TOOL_CONTRACT,
    DynamicTestKind.CREDENTIAL: DynamicProfile.CREDENTIAL_EXFILTRATION,
    DynamicTestKind.PROTOCOL_CONTRACT: DynamicProfile.PROTOCOL,
    DynamicTestKind.OUTPUT_INJECTION: DynamicProfile.PROMPT_INJECTION,
    DynamicTestKind.TOOL_POISONING: DynamicProfile.PROMPT_INJECTION,
    DynamicTestKind.RUG_PULL: DynamicProfile.RUG_PULL,
    DynamicTestKind.HIGH_IMPACT: DynamicProfile.TOOL_CONTRACT,
    DynamicTestKind.RESOURCE_EXHAUSTION: DynamicProfile.RESOURCE_EXHAUSTION,
}

_REQUIRED_DYNAMIC_KINDS = {
    DynamicTestKind.COMMAND,
    DynamicTestKind.SSRF,
    DynamicTestKind.CREDENTIAL,
    DynamicTestKind.HIGH_IMPACT,
    DynamicTestKind.RESOURCE_EXHAUSTION,
}


def _dynamic_need(candidate: DynamicTestCandidate) -> DynamicNeed:
    if candidate.kind in _REQUIRED_DYNAMIC_KINDS:
        return DynamicNeed.REQUIRED
    return DynamicNeed.RECOMMENDED


def _retryable_environment_failure(job: DynamicJob) -> bool:
    """Retry only failures made obsolete by runtime capability changes."""

    if job.status is not DynamicJobStatus.FAILED:
        return False
    reason = (job.failure_reason or "").casefold()
    return job.reason_code == "RUNTIME_IMAGE_MISSING" or (
        "unable to find image" in reason and "agentguard-mcp-" in reason
    ) or "no supported python or javascript entrypoint was discovered" in reason or (
        "/go/pkg/sumdb/" in reason and "no such file or directory" in reason
    )


class DynamicMcpApplication:
    def __init__(
        self,
        *,
        platform_repository: PlatformRepository,
        job_store: SQLiteDynamicJobStore,
        staging: StagedInputStore,
        package_proxy_url: str | None = None,
        npm_registry_url: str | None = None,
        go_proxy_url: str | None = None,
        capability_provider: CachedRuntimeCapabilityProbe | None = None,
    ) -> None:
        self.platform_repository = platform_repository
        self.job_store = job_store
        self.staging = staging
        self.dependencies = ContainerDependencyBuilder(
            package_proxy_url=package_proxy_url,
            npm_registry_url=npm_registry_url,
            go_proxy_url=go_proxy_url,
        )
        self.capability_provider = capability_provider or CachedRuntimeCapabilityProbe()
        self._automatic_schedule_lock = Lock()
        self._automatic_schedule_in_progress: set[str] = set()
        self._automatic_schedule_completed: set[str] = set()
        self._preflight_cache: dict[tuple[str, str, str], DynamicPreflight] = {}
        self.enabled = True

    def capabilities(self, actor: Actor) -> RuntimeCapabilities:
        require_role(actor, Role.REPORT_READER)
        return self.capability_provider()

    def schedule_after_static(self, result: StoredScanResult) -> tuple[DynamicJob, ...]:
        """Automatically queue every executable MCP candidate after static detection."""

        if not self.enabled:
            return ()
        task = result.task
        if (
            task.target_type is not TargetType.MCP_SOURCE
            or task.detection_mode is not DetectionMode.ENFORCED_GATE
            or result.decision is None
        ):
            return ()
        repository_report = result.evidence.mcp_repository_report
        if repository_report is None or not result.evidence.dynamic_candidates:
            return ()

        with self._automatic_schedule_lock:
            if (
                task.task_id in self._automatic_schedule_completed
                or task.task_id in self._automatic_schedule_in_progress
            ):
                return ()
            self._automatic_schedule_in_progress.add(task.task_id)

        queued_jobs: list[DynamicJob] = []
        scheduling_failed = False
        try:
            source_reference = f"dynamic-ref://{task.target_hash}"
            source = self.staging.resolve_dynamic(
                source_reference,
                expected_hash=task.target_hash,
            )
            for candidate in result.evidence.dynamic_candidates:
                if candidate.owner_scope != "server" or not candidate.server_id:
                    continue
                latest = self.job_store.find_latest(
                    static_task_id=task.task_id,
                    candidate_id=candidate.candidate_id,
                )
                if (
                    latest is not None
                    and latest.authorization.sandbox_policy_version
                    == DYNAMIC_SANDBOX_POLICY_VERSION
                    and not _retryable_environment_failure(latest)
                ):
                    continue
                try:
                    candidate = DynamicTestCandidate.model_validate(
                        candidate.model_dump(mode="python")
                    )
                    preflight = self._cached_preflight_resolved(
                        task,
                        candidate,
                        repository_report,
                        source=source,
                    )
                    if preflight.status not in {
                        DynamicPreflightStatus.READY,
                        DynamicPreflightStatus.DISCOVERY_REQUIRED,
                    }:
                        if preflight.status is DynamicPreflightStatus.CONFIGURATION_REQUIRED:
                            scheduling_failed = True
                        continue
                    job = DynamicJobStateMachine.authorize(
                        candidate,
                        static_task_id=task.task_id,
                        source_sha256=task.target_hash,
                        source_reference=source_reference,
                        scan_result_id=repository_report.scan_result_id,
                        profiles=(_PROFILE_BY_KIND[candidate.kind],),
                        actor="system:static-scan",
                        valid_for_seconds=7 * 24 * 60 * 60,
                    )
                    queued = DynamicJobStateMachine.queue(job)
                    self.job_store.save_transition(
                        None,
                        queued,
                        actor="system:static-scan",
                        reason_code="DYNAMIC_AUTO_QUEUED",
                    )
                    queued_jobs.append(queued)
                except (LookupError, ValueError) as exc:
                    # Entrypoint/runtime resolution failures are deterministic for the
                    # immutable static artifact. Retrying them on every task-plan poll
                    # makes an unsupported candidate look permanently queued in the UI.
                    logger.info(
                        "automatic MCP dynamic scheduling marked candidate {} for task {} "
                        "as unsupported: {}",
                        candidate.candidate_id,
                        task.task_id,
                        str(exc),
                    )
                except Exception as exc:
                    scheduling_failed = True
                    logger.warning(
                        "automatic MCP dynamic scheduling skipped candidate {} for task {}: {}: {}",
                        candidate.candidate_id,
                        task.task_id,
                        type(exc).__name__,
                        str(exc),
                    )
        except Exception:
            with self._automatic_schedule_lock:
                self._automatic_schedule_in_progress.discard(task.task_id)
            raise
        with self._automatic_schedule_lock:
            self._automatic_schedule_in_progress.discard(task.task_id)
            if not scheduling_failed:
                self._automatic_schedule_completed.add(task.task_id)
        return tuple(queued_jobs)

    def authorize_compatibility(
        self,
        *,
        actor: Actor,
        static_task_id: str,
        declared_transport: str,
        valid_for_seconds: int = 900,
    ) -> tuple[DynamicJob, DynamicPreflight]:
        """Queue one scanner-owned MCP handshake without changing risk state."""
        require_role(actor, Role.SCAN_OPERATOR)
        normalized_transport = declared_transport.replace("_", "-")
        try:
            selected_transport = McpTransport(normalized_transport)
        except ValueError as exc:
            raise ValueError("SDK compatibility transport is unsupported") from exc
        if selected_transport is McpTransport.UNKNOWN:
            raise ValueError("SDK compatibility requires one declared transport")
        task, result, repository_report = self._resolve_task(static_task_id)
        deployments = repository_report.manifest.deployment_units
        if len(deployments) != 1:
            raise ValueError("SDK compatibility execution requires exactly one MCP server")
        deployment = deployments[0]
        if not deployment.entrypoints:
            raise ValueError("SDK compatibility execution requires one resolved entrypoint")
        candidate = DynamicTestCandidate(
            candidate_id=stable_id(
                "mcp_sdk_compat_candidate",
                static_task_id,
                deployment.server_id,
                task.target_hash,
                selected_transport.value,
            ),
            repository_id=repository_report.manifest.repository_target_hash,
            server_id=deployment.server_id,
            owner_scope="server",
            source_rule_ids=("M-PROTO-OUTPUT-SCHEMA-001",),
            source_file=deployment.entrypoints[0],
            tool_name="__sdk_compatibility__",
            parameter="__protocol_handshake__",
            static_rule_id="M-PROTO-OUTPUT-SCHEMA-001",
            kind=DynamicTestKind.PROTOCOL_CONTRACT,
            safety_constraints=(
                "initialize and tools/list only",
                "tools/call is forbidden",
                "no production credentials or external targets",
            ),
        )
        preflight = self._preflight_resolved(task, candidate, repository_report)
        if preflight.status not in {
            DynamicPreflightStatus.READY,
            DynamicPreflightStatus.DISCOVERY_REQUIRED,
        }:
            raise ValueError(
                "SDK compatibility preflight blocked authorization: "
                + ",".join(preflight.reason_codes)
            )
        profiles = (DynamicProfile.PROTOCOL,)
        existing = self.job_store.find_active(
            candidate_id=candidate.candidate_id,
            source_sha256=task.target_hash,
            profile_values=(DynamicProfile.PROTOCOL.value,),
        )
        if existing is not None:
            return existing, preflight
        source_reference = f"dynamic-ref://{task.target_hash}"
        self.staging.resolve_dynamic(source_reference, expected_hash=task.target_hash)
        job = DynamicJobStateMachine.authorize(
            candidate,
            static_task_id=static_task_id,
            source_sha256=task.target_hash,
            source_reference=source_reference,
            scan_result_id=repository_report.scan_result_id,
            profiles=profiles,
            actor=actor.actor_id,
            purpose=DynamicJobPurpose.SDK_COMPATIBILITY,
            declared_transport=selected_transport.value,
            valid_for_seconds=valid_for_seconds,
        )
        queued = DynamicJobStateMachine.queue(job)
        self.job_store.save_transition(
            None, job, actor=actor.actor_id, reason_code="SDK_COMPATIBILITY_AUTHORIZED"
        )
        self.job_store.save_transition(
            job, queued, actor=actor.actor_id, reason_code="SDK_COMPATIBILITY_QUEUED"
        )
        return queued, preflight

    def preflight(
        self,
        *,
        actor: Actor,
        static_task_id: str,
        candidate_id: str,
    ) -> DynamicPreflight:
        if not (actor.has_role(Role.REPORT_READER) or actor.has_role(Role.SCAN_OPERATOR)):
            require_role(actor, Role.REPORT_READER)
        task, _, candidate, repository_report = self._resolve_candidate(
            static_task_id, candidate_id
        )
        return self._cached_preflight_resolved(task, candidate, repository_report)

    def _cached_preflight_resolved(
        self,
        task: ScanTask,
        candidate: DynamicTestCandidate,
        repository_report: McpRepositoryScanReport,
        *,
        source: Path | None = None,
    ) -> DynamicPreflight:
        cache_key = (
            task.target_hash,
            candidate.server_id or "",
            candidate.source_file or "",
        )
        with self._automatic_schedule_lock:
            cached = self._preflight_cache.get(cache_key)
        if cached is not None:
            return cached.model_copy(update={"dynamic_need": _dynamic_need(candidate)})

        preflight = self._preflight_resolved(
            task,
            candidate,
            repository_report,
            source=source,
        )
        with self._automatic_schedule_lock:
            self._preflight_cache[cache_key] = preflight
        return preflight

    def _preflight_resolved(
        self,
        task: ScanTask,
        candidate: DynamicTestCandidate,
        repository_report: McpRepositoryScanReport,
        *,
        source: Path | None = None,
    ) -> DynamicPreflight:
        if source is None:
            source = self.staging.resolve_dynamic(
                f"dynamic-ref://{task.target_hash}",
                expected_hash=task.target_hash,
            )
        entrypoint = resolve_entrypoint(
            repository_report,
            candidate.server_id or "",
            preferred_source=candidate.source_file,
        )
        transport_resolution = resolve_transport(
            source,
            entrypoint,
            repository=repository_report,
            server_id=candidate.server_id,
        )
        execution_contract = resolve_execution_contract(source, entrypoint)
        variants = tuple(
            DynamicEntrypointVariant(
                runtime=item.runtime,
                entrypoint=item.entrypoint,
                args=item.args,
                transport=resolution.transport,
                transport_proof_level=resolution.proof_level,
                selected=item == entrypoint,
            )
            for item in resolve_entrypoint_candidates(
                repository_report,
                candidate.server_id or "",
            )
            for resolution in (
                resolve_transport(
                    source,
                    item,
                    repository=repository_report,
                    server_id=candidate.server_id,
                ),
            )
        )
        dependency_mode, dependency_reasons = self.dependencies.preflight(
            source_root=source,
            source_sha256=task.target_hash,
            entrypoint=entrypoint,
        )
        dependency_scope, dependency_manifest, environment_fidelity = (
            self.dependencies.describe_scope(source, entrypoint)
        )
        reasons = list(dependency_reasons)
        runtime_capabilities = self.capability_provider()
        if entrypoint.runtime not in runtime_capabilities.supported_runtimes:
            reasons.append(f"{entrypoint.runtime.upper()}_RUNTIME_IMAGE_REQUIRED")
        if execution_contract.kind is ExecutionContractKind.UNKNOWN:
            reasons.append("ASGI_TARGET_AMBIGUOUS")
            status = DynamicPreflightStatus.CONFLICTED
        elif transport_resolution.proof_level is TransportProofLevel.CONFLICTED:
            reasons.append("TRANSPORT_CONFLICT")
            status = DynamicPreflightStatus.CONFLICTED
        elif any(
            item
            in {
                "NODE_LOCK_REQUIRED",
                "NODE_LOCK_INVALID",
                "PYTHON_REQUIREMENTS_UNSUPPORTED",
                "PYTHON_MANIFEST_UNSUPPORTED",
            }
            for item in reasons
        ):
            status = DynamicPreflightStatus.UNSUPPORTED
        elif reasons:
            status = DynamicPreflightStatus.CONFIGURATION_REQUIRED
        elif (
            transport_resolution.transport is McpTransport.UNKNOWN
            or transport_resolution.proof_level
            in {TransportProofLevel.INFERRED, TransportProofLevel.UNRESOLVED}
        ):
            reasons.append("TRANSPORT_DISCOVERY_REQUIRED")
            status = DynamicPreflightStatus.DISCOVERY_REQUIRED
        else:
            status = DynamicPreflightStatus.READY
        return DynamicPreflight(
            status=status,
            dynamic_need=_dynamic_need(candidate),
            execution_eligibility=ExecutionEligibility(status.value),
            runtime=entrypoint.runtime,
            entrypoint=entrypoint.entrypoint,
            execution_contract=execution_contract.kind.value,
            execution_contract_proof=execution_contract.proof_level,
            execution_contract_evidence=execution_contract.evidence_chain,
            execution_contract_resolution=execution_contract.resolution_method,
            launch_fidelity=(
                "framework_adapted"
                if execution_contract.kind is ExecutionContractKind.PYTHON_ASGI
                else "scanner_wrapped"
                if execution_contract.introspection_candidates
                else "native"
            ),
            transport=transport_resolution.transport,
            transport_family=(
                "http_jsonrpc"
                if execution_contract.kind is ExecutionContractKind.PYTHON_ASGI
                else "stdio"
                if transport_resolution.transport is McpTransport.STDIO
                else "sse"
                if transport_resolution.transport is McpTransport.LEGACY_SSE
                else "http_jsonrpc"
                if transport_resolution.transport is McpTransport.STREAMABLE_HTTP
                else "unknown"
            ),
            transport_proof_level=transport_resolution.proof_level,
            transport_evidence=transport_resolution.evidence,
            entrypoint_variants=variants,
            dependency_mode=dependency_mode,
            dependency_scope=dependency_scope,
            dependency_manifest=dependency_manifest,
            environment_fidelity=environment_fidelity,
            reason_codes=tuple(sorted(set(reasons))),
            package_proxy_configured=self.dependencies.package_proxy_url is not None,
            npm_registry_configured=self.dependencies.npm_registry_url is not None,
            go_proxy_configured=self.dependencies.go_proxy_url is not None,
            scanner_adapter_allowed=scanner_adapter_eligible(source, entrypoint),
        )

    def _resolve_task(
        self,
        static_task_id: str,
    ) -> tuple[ScanTask, StoredScanResult, McpRepositoryScanReport]:
        task = self.platform_repository.get_task(static_task_id)
        result = self.platform_repository.get_result(static_task_id)
        if task is None or result is None:
            raise LookupError("static MCP task result was not found")
        if task.detection_mode is not DetectionMode.ENFORCED_GATE or result.decision is None:
            raise ValueError("MCP dynamic execution requires an enforced static Gate decision")
        repository_report = result.evidence.mcp_repository_report
        if repository_report is None:
            raise ValueError("static result does not contain an MCP repository report")
        return task, result, repository_report

    def task_plan(
        self,
        actor: Actor,
        *,
        static_task_id: str,
    ) -> DynamicTaskPlan:
        require_role(actor, Role.REPORT_READER)
        result = self.platform_repository.get_result(static_task_id)
        if result is None:
            raise LookupError("static MCP task result was not found")
        # Reconcile tasks whose original post-static callback failed or which
        # were completed before automatic scheduling was introduced. The
        # scheduler is idempotent and only creates missing candidate jobs.
        self.schedule_after_static(result)
        latest_jobs = {
            job.authorization.candidate_id: job
            for job in self.job_store.find_latest_for_task(static_task_id)
        }
        items: list[DynamicPlanItem] = []
        for candidate in result.evidence.dynamic_candidates:
            try:
                preflight = self.preflight(
                    actor=actor,
                    static_task_id=static_task_id,
                    candidate_id=candidate.candidate_id,
                )
            except (LookupError, ValueError) as exc:
                reason_code = (
                    "RUNTIME_NOT_SUPPORTED"
                    if "no supported Python, JavaScript, or Go entrypoint" in str(exc)
                    else "ENTRYPOINT_UNRESOLVED"
                )
                items.append(
                    DynamicPlanItem(
                        candidate_id=candidate.candidate_id,
                        server_id=candidate.server_id,
                        source_file=candidate.source_file,
                        dynamic_need=_dynamic_need(candidate),
                        execution_eligibility=ExecutionEligibility.UNSUPPORTED,
                        reason_codes=(reason_code,),
                        latest_job=latest_jobs.get(candidate.candidate_id),
                    )
                )
                continue
            items.append(
                DynamicPlanItem(
                    candidate_id=candidate.candidate_id,
                    server_id=candidate.server_id,
                    source_file=candidate.source_file,
                    dynamic_need=preflight.dynamic_need,
                    execution_eligibility=preflight.execution_eligibility,
                    reason_codes=preflight.reason_codes,
                    preflight=preflight,
                    latest_job=latest_jobs.get(candidate.candidate_id),
                )
            )
        counts: dict[str, int] = {}
        for item in items:
            key = item.execution_eligibility.value
            counts[key] = counts.get(key, 0) + 1
        return DynamicTaskPlan(
            static_task_id=static_task_id,
            items=tuple(items),
            counts=counts,
        )

    def _resolve_candidate(
        self,
        static_task_id: str,
        candidate_id: str,
    ) -> tuple[
        ScanTask,
        StoredScanResult,
        DynamicTestCandidate,
        McpRepositoryScanReport,
    ]:
        task, result, repository_report = self._resolve_task(static_task_id)
        candidate = next(
            (
                item
                for item in result.evidence.dynamic_candidates
                if item.candidate_id == candidate_id
            ),
            None,
        )
        if candidate is None:
            raise LookupError("dynamic candidate was not found in the static result")
        return task, result, candidate, repository_report

    def require_job(self, actor: Actor, job_id: str) -> DynamicJob:
        require_role(actor, Role.REPORT_READER)
        job = self.job_store.get_job(job_id)
        if job is None:
            raise LookupError("dynamic job was not found")
        return job

    def result(self, actor: Actor, job_id: str) -> DynamicResult:
        require_role(actor, Role.REPORT_READER)
        result = self.job_store.get_result(job_id)
        if result is None:
            raise LookupError("dynamic result was not found")
        return result

    def candidate_job(
        self,
        actor: Actor,
        *,
        static_task_id: str,
        candidate_id: str,
    ) -> DynamicCandidateJobState:
        require_role(actor, Role.REPORT_READER)
        _, result, _, _ = self._resolve_candidate(static_task_id, candidate_id)
        self.schedule_after_static(result)
        job = self.job_store.find_latest(
            static_task_id=static_task_id,
            candidate_id=candidate_id,
        )
        return DynamicCandidateJobState(
            static_task_id=static_task_id,
            candidate_id=candidate_id,
            state=job.status.value if job is not None else "not_scheduled",
            job=job,
        )

    def task_candidate_jobs(
        self,
        actor: Actor,
        *,
        static_task_id: str,
    ) -> dict[str, DynamicJob]:
        require_role(actor, Role.REPORT_READER)
        result = self.platform_repository.get_result(static_task_id)
        if result is None:
            raise LookupError("static MCP task result was not found")
        self.schedule_after_static(result)
        allowed_candidate_ids = {item.candidate_id for item in result.evidence.dynamic_candidates}
        return {
            job.authorization.candidate_id: job
            for job in self.job_store.find_latest_for_task(static_task_id)
            if job.authorization.candidate_id in allowed_candidate_ids
        }

    def events(self, actor: Actor, job_id: str) -> tuple[DynamicJobEvent, ...]:
        require_role(actor, Role.REPORT_READER)
        self.require_job(actor, job_id)
        return self.job_store.list_events(job_id)

    def cancel(self, actor: Actor, job_id: str) -> DynamicJob:
        require_role(actor, Role.SCAN_OPERATOR)
        job = self.require_job(actor, job_id)
        if job.status not in {DynamicJobStatus.AUTHORIZED, DynamicJobStatus.QUEUED}:
            raise ValueError("only non-running dynamic jobs can be cancelled through the API")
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
            reason_code="CANCELLED_BY_OPERATOR",
        )
        return cancelled
