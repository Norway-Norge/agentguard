"""Independent Docker worker for automatically scheduled local MCP execution."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from loguru import logger

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256, stable_id
from agentshield.agentguard.security_pipeline.common.enums import TargetType
from agentshield.agentguard.security_pipeline.dynamic_runtime.artifacts import DynamicEvidenceStore
from agentshield.agentguard.security_pipeline.dynamic_runtime.canary import CanaryManager, RuntimeCanaryBundle
from agentshield.agentguard.security_pipeline.dynamic_runtime.dependencies import (
    ContainerDependencyBuilder,
    DependencyPreparationError,
    python_runtime_environment,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.entrypoint import (
    ExecutionContractKind,
    McpTransport,
    TransportDiscoveryError,
    UnsupportedTransportError,
    discover_http_endpoint_hints,
    has_network_listener_hint,
    resolve_entrypoint,
    resolve_execution_contract,
    resolve_transport,
    scanner_adapter_eligible,
    scanner_adapter_target_name,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.injection_assessment import InjectionVerdict
from agentshield.agentguard.security_pipeline.dynamic_runtime.models import (
    CanaryTrace,
    CanaryTraceNode,
    CanaryTraceNodeStatus,
    CanaryTraceStatus,
    DynamicAttemptStatus,
    DynamicDiscoverySession,
    DynamicExecutionMode,
    DynamicFindingStatus,
    DynamicJob,
    DynamicJobPurpose,
    DynamicJobStatus,
    DynamicProfile,
    DynamicResult,
    DynamicTransportAttempt,
    McpConformance,
    OracleFact,
    OracleProofLevel,
    OracleProviderKind,
    OracleResult,
    OracleVerdict,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.oracle import CompositeOracle
from agentshield.agentguard.security_pipeline.dynamic_runtime.policy import (
    RuntimePolicyAction,
    RuntimePolicyContext,
    RuntimePolicyMode,
    ToolCallPolicyEvaluator,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.probe import (
    HttpProbeError,
    McpHttpProbe,
    McpStdioProbe,
    ProbeError,
    ProbeExecution,
    TargetProcessExitedError,
    diagnose_process_output,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.redecision import (
    DynamicRedecisionService,
    DynamicResultIntegrityError,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import (
    DockerSandboxPolicy,
    StructuredEntrypoint,
    build_docker_run_command,
    build_python_adapter_run_command,
    build_python_asgi_introspection_command,
    build_python_asgi_run_command,
)
from agentshield.agentguard.security_pipeline.dynamic_runtime.state_machine import DynamicJobStateMachine
from agentshield.agentguard.security_pipeline.dynamic_runtime.storage import SQLiteDynamicJobStore
from agentshield.agentguard.security_pipeline.input_context.hashing import host_filesystem_path
from agentshield.agentguard.security_pipeline.mcp.source_detection.models import (
    RUG_PULL_SEQUENCE_TOOL,
    DynamicTestKind,
)
from agentshield.agentguard.security_pipeline.mcp.source_detection.repository import McpRepositoryScanReport
from agentshield.agentguard.security_pipeline.platform.llm.advice.service import ResolutionAdviceService
from agentshield.agentguard.security_pipeline.platform.models import utc_now
from agentshield.agentguard.security_pipeline.platform.security import redact_payload, redact_text
from agentshield.agentguard.security_pipeline.platform.staging import StagedInputStore
from agentshield.agentguard.security_pipeline.platform.storage.repositories import PlatformRepository

_CONTRACT_ONLY_RULES = {
    "M-PROTO-OUTPUT-SCHEMA-001",
    "M-PROTO-ANNOTATION-001",
    "M-PROTO-ANNOTATION-002",
}
_CREDENTIAL_FIELD = re.compile(
    r"(?:authorization|cookie|api[-_ ]?key|access[-_ ]?token|refresh[-_ ]?token|"
    r"password|private[-_ ]?key|client[-_ ]?secret|credential|bearer[-_ ]?token)",
    re.IGNORECASE,
)
_CREDENTIAL_PLACEHOLDERS = frozenset(
    {"", "none", "null", "missing", "required", "unavailable", "not configured", "redacted"}
)


def _run(*args: str, timeout: float = 180.0) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            args,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(
            args,
            124,
            "",
            "Docker control command timed out",
        )


def _redact(value: Any, canary: RuntimeCanaryBundle | None) -> Any:
    if isinstance(value, str):
        redacted = redact_text(value)
        if canary is not None:
            for source, raw in canary.values:
                redacted = redacted.replace(raw, f"[CANARY:{source}:REDACTED]")
        return redacted
    if isinstance(value, list | tuple):
        return [_redact(item, canary) for item in value]
    if isinstance(value, dict):
        redacted_payload = redact_payload({str(key): item for key, item in value.items()})
        if isinstance(redacted_payload, dict):
            return {
                str(key): _redact(item, canary)
                for key, item in redacted_payload.items()
            }
        return redacted_payload
    return value


def _credential_material_observed(value: Any) -> bool:
    if isinstance(value, dict):
        for key, item in value.items():
            if _CREDENTIAL_FIELD.search(str(key)) and (
                not isinstance(item, str)
                or item.strip().casefold() not in _CREDENTIAL_PLACEHOLDERS
            ) and item is not None and not isinstance(item, bool):
                return True
            if _credential_material_observed(item):
                return True
    if isinstance(value, list | tuple):
        return any(_credential_material_observed(item) for item in value)
    return isinstance(value, str) and redact_text(value) != value


def _contract_change_observation(item: dict[str, JsonValue]) -> str:
    fields = item.get("fields")
    rendered_fields = (
        ",".join(str(field) for field in fields) if isinstance(fields, list) else ""
    )
    return (
        f"{item.get('tool_name', 'unknown')}:"
        f"{item.get('change', 'modified')}:"
        f"{rendered_fields}"
    )


class DockerContainerStartError(HttpProbeError):
    pass


class DynamicMcpWorker:
    def __init__(
        self,
        *,
        job_store: SQLiteDynamicJobStore,
        platform_repository: PlatformRepository,
        staging: StagedInputStore,
        workspace_root: Path,
        evidence_root: Path,
        worker_id: str,
        policy: DockerSandboxPolicy | None = None,
        package_proxy_url: str | None = None,
        npm_registry_url: str | None = None,
        go_proxy_url: str | None = None,
        rules_root: Path | None = None,
        scanner_environment: dict[str, str] | None = None,
        advice: ResolutionAdviceService | None = None,
    ) -> None:
        self.job_store = job_store
        self.platform_repository = platform_repository
        self.staging = staging
        self.workspace_root = workspace_root.resolve()
        self.workspace_root.mkdir(parents=True, exist_ok=True)
        self.evidence = DynamicEvidenceStore(evidence_root)
        self.worker_id = worker_id
        self.scanner_environment = dict(scanner_environment or {})
        if any(not key.startswith("AGENTGUARD_") for key in self.scanner_environment):
            raise ValueError("scanner environment keys must use the AGENTGUARD_ namespace")
        self.policy = policy or DockerSandboxPolicy()
        run_id = "dynamic_run_" + canonical_sha256(str(self.workspace_root))[:16]
        self.dependencies = ContainerDependencyBuilder(
            policy=self.policy,
            package_proxy_url=package_proxy_url,
            npm_registry_url=npm_registry_url,
            go_proxy_url=go_proxy_url,
            wheel_cache_root=self.workspace_root / "_shared-wheel-cache",
            run_id=run_id,
        )
        self.probe = McpStdioProbe(
            timeout_seconds=min(30.0, self.policy.timeout_seconds / 4),
            rules_root=rules_root,
            rug_pull_max_calls=self.policy.rug_pull_max_calls,
            rug_pull_max_tools=self.policy.rug_pull_max_tools,
        )
        self.http_probe = McpHttpProbe(
            policy=self.policy,
            timeout_seconds=self.policy.timeout_seconds,
            rules_root=rules_root,
        )
        self.oracle = CompositeOracle()
        self.redecision = DynamicRedecisionService(platform_repository, advice=advice)
        self.tool_policy = ToolCallPolicyEvaluator()
        self._active_attempts: dict[str, list[DynamicTransportAttempt]] = {}

    def run_once(self) -> DynamicJob | None:
        job = self.job_store.claim_next(self.worker_id)
        if job is None:
            return None
        if not hasattr(self, "_active_attempts"):
            self._active_attempts = {}
        self._active_attempts[job.job_id] = []
        try:
            return self._execute(job)
        except Exception as exc:
            reason_code = self._failure_code(exc)
            if isinstance(
                exc,
                (
                    DependencyPreparationError,
                    TimeoutError,
                    PermissionError,
                    ValueError,
                    LookupError,
                    UnsupportedTransportError,
                    TransportDiscoveryError,
                    HttpProbeError,
                    ProbeError,
                    DynamicResultIntegrityError,
                ),
            ):
                logger.warning(
                    "dynamic MCP job failed: job_id={} candidate_id={} server_id={} "
                    "stage=preparing_or_execution reason_code={} error_type={} detail={}",
                    job.job_id,
                    job.candidate.candidate_id,
                    job.authorization.required_server_id,
                    reason_code,
                    type(exc).__name__,
                    self._failure_summary(exc),
                )
            else:
                logger.exception("dynamic MCP job {} failed", job.job_id)
            current = self.job_store.get_job(job.job_id) or job
            if current.status.value in {"completed", "failed", "cancelled", "expired"}:
                return current
            suffix = job.job_id[-16:]
            cleanup_completed = self._cleanup(
                target_name=f"agentguard-{job.job_id[-24:]}",
                probe_name=f"agentguard-probe-{suffix}",
                sink_name=f"agentguard-sink-{suffix}",
                network_name=f"agentguard-net-{suffix}",
            )
            if current.authorization.purpose is not DynamicJobPurpose.SDK_COMPATIBILITY:
                try:
                    result = self.redecision.apply_failure(
                        current,
                        reason_code=reason_code,
                    )
                    self.job_store.save_result(result)
                except Exception:
                    logger.exception(
                        "dynamic MCP failure propagation for {} could not be persisted",
                        job.job_id,
                    )
            failed = DynamicJobStateMachine.fail(
                current,
                reason_code=reason_code,
                reason=self._failure_summary(exc),
                cleanup_completed=cleanup_completed,
                transport_attempts=tuple(self._active_attempts.get(job.job_id, ())),
            )
            self.job_store.save_transition(
                current,
                failed,
                actor=self.worker_id,
                reason_code=failed.reason_code or "DYNAMIC_EXECUTION_FAILED",
            )
            if not self._remove_job_workspace(job.job_id):
                logger.error("dynamic MCP workspace cleanup failed: job_id={}", job.job_id)
            return failed
        finally:
            self._active_attempts.pop(job.job_id, None)

    def _record_attempt(
        self,
        job: DynamicJob,
        *,
        transport: McpTransport,
        status: DynamicAttemptStatus,
        process_started: bool,
        observed_ports: tuple[int, ...] = (),
        selected_endpoint: str | None = None,
        reason_code: str | None = None,
        diagnostic: str | None = None,
        execution_mode: DynamicExecutionMode = DynamicExecutionMode.ORIGINAL_ENTRYPOINT,
        probe: ProbeExecution | None = None,
    ) -> None:
        attempts = self._active_attempts.setdefault(job.job_id, [])
        attempts.append(
            DynamicTransportAttempt(
                attempt_id=stable_id(
                    "dynamic_attempt",
                    job.job_id,
                    execution_mode.value,
                    transport.value,
                    len(attempts),
                ),
                transport=transport.value,
                execution_mode=execution_mode,
                status=status,
                process_started=process_started,
                observed_ports=observed_ports,
                selected_endpoint=selected_endpoint,
                reason_code=reason_code,
                diagnostic=diagnostic,
                mcp_conformance=(
                    probe.mcp_conformance if probe is not None else McpConformance.UNKNOWN
                ),
                compatibility_warnings=(probe.compatibility_warnings if probe is not None else ()),
                handshake_steps=(probe.handshake_steps or {} if probe is not None else {}),
            )
        )

    def _run_scanner_adapter(
        self,
        job: DynamicJob,
        *,
        artifact_root: Path,
        entrypoint: StructuredEntrypoint,
        network_name: str,
        environment: dict[str, str],
        output_root: Path,
        home_root: Path,
        sink_url: str | None,
        canary: RuntimeCanaryBundle | None,
        allow_tool_call: bool,
        allow_unlisted_tool_call: bool,
        policy_context: RuntimePolicyContext,
        active_prompt_probe: bool,
        on_started: Callable[[], None],
    ) -> ProbeExecution:
        target_name = f"agentguard-{job.job_id[-24:]}"
        self._remove_docker_resource(resource="container", name=target_name)
        command = build_python_adapter_run_command(
            job_id=job.job_id,
            source_root=artifact_root,
            entrypoint=entrypoint,
            policy=self.policy,
            network_name=network_name,
            environment=environment,
            writable_root=output_root,
            synthetic_home=home_root,
            adapter_target=scanner_adapter_target_name(artifact_root, entrypoint),
            writable_source=DynamicProfile.COMMAND_EXECUTION in job.authorization.profiles,
        )
        probe = self.probe.run(
            command,
            tool_name=job.candidate.tool_name,
            candidate_parameter=job.candidate.parameter,
            profiles=job.authorization.profiles,
            canary=canary,
            sink_url=sink_url,
            allow_tool_call=allow_tool_call,
            allow_unlisted_tool_call=allow_unlisted_tool_call,
            policy_evaluator=self.tool_policy,
            policy_context=policy_context,
            candidate_kind=job.candidate.kind,
            active_prompt_probe=active_prompt_probe,
            on_started=on_started,
        )
        return replace(
            probe,
            execution_mode=DynamicExecutionMode.SCANNER_ADAPTED,
        )

    @staticmethod
    def _failure_code(exc: Exception) -> str:
        if "WORKSPACE_CLEANUP_FAILED" in str(exc):
            return "WORKSPACE_CLEANUP_FAILED"
        if isinstance(exc, TargetProcessExitedError):
            return exc.reason_code
        if isinstance(exc, DockerContainerStartError):
            rendered = str(exc)
            for reason in (
                "DEPENDENCY_IMPORT_FAILED",
                "TARGET_SYNTAX_ERROR",
                "FRAMEWORK_API_INCOMPATIBLE",
                "TARGET_HTTP_RUNTIME_ERROR",
                "HTTP_APPLICATION_ERROR",
            ):
                if reason in rendered:
                    return (
                        "TARGET_HTTP_RUNTIME_ERROR"
                        if reason == "HTTP_APPLICATION_ERROR"
                        else reason
                    )
            return "DOCKER_RUN_FAILED"
        if isinstance(exc, TimeoutError):
            return "SANDBOX_TIMEOUT"
        if isinstance(exc, DependencyPreparationError):
            return exc.reason_code
        if isinstance(exc, UnsupportedTransportError):
            return "UNSUPPORTED_MCP_TRANSPORT"
        if isinstance(exc, TransportDiscoveryError):
            return "TRANSPORT_DISCOVERY_FAILED"
        if isinstance(exc, HttpProbeError):
            rendered = str(exc)
            for marker, reason in (
                ("MCP_INITIALIZE_RESULT_INVALID", "MCP_INITIALIZE_INVALID"),
                ("MCP_INITIALIZE_PROTOCOL_VERSION_INVALID", "MCP_INITIALIZE_INVALID"),
                ("MCP_INITIALIZE_IDENTITY_INVALID", "MCP_INITIALIZE_INVALID"),
                ("MCP_TOOLS_INVALID", "MCP_TOOLS_LIST_INVALID"),
                ("MCP_RESPONSE_ID_MISMATCH", "MCP_HANDSHAKE_INVALID"),
                ("MCP_RESPONSE_REQUIRED", "MCP_HANDSHAKE_INVALID"),
            ):
                if marker in rendered:
                    return reason
            for reason in (
                "HTTP_LISTENER_TIMEOUT",
                "HTTP_LISTENER_NOT_FOUND",
                "HTTP_ENDPOINT_UNRESOLVED",
                "HTTP_REDIRECT_BLOCKED",
                "HTTP_RESPONSE_LIMIT_EXCEEDED",
                "SSE_EVENT_LIMIT_EXCEEDED",
                "SSE_EVENT_COUNT_EXCEEDED",
            ):
                if reason in rendered:
                    return reason
            if "HTTP_STATUS_500" in rendered:
                return "TARGET_HTTP_RUNTIME_ERROR"
            return "HTTP_PROTOCOL_PROBE_FAILED"
        if isinstance(exc, PermissionError):
            return "AUTHORIZATION_INVALID"
        if isinstance(exc, DynamicResultIntegrityError):
            return "DYNAMIC_RESULT_INTEGRITY_FAILED"
        if isinstance(exc, ValueError):
            for reason in (
                "DEPENDENCY_IMPORT_FAILED",
                "ASGI_TARGET_AMBIGUOUS",
                "ASGI_IMPORT_FAILED",
                "ASGI_IMPORT_RUNTIME_EXCEPTION",
                "ASGI_APPLICATION_INVALID",
                "ASGI_INTROSPECTION_FAILED",
            ):
                if reason in str(exc):
                    return reason
            return "DYNAMIC_INPUT_INVALID"
        return "DYNAMIC_EXECUTION_FAILED"

    @staticmethod
    def _failure_summary(exc: Exception) -> str:
        if isinstance(exc, TargetProcessExitedError):
            return str(exc)[:1024]
        if isinstance(exc, DockerContainerStartError):
            return str(exc)[:1024] or "Docker could not create the target container"
        if isinstance(
            exc,
            (
                DependencyPreparationError,
                UnsupportedTransportError,
                TransportDiscoveryError,
                HttpProbeError,
                ProbeError,
                TimeoutError,
                PermissionError,
                ValueError,
                LookupError,
                DynamicResultIntegrityError,
            ),
        ):
            return str(exc)[:1024] or type(exc).__name__
        return type(exc).__name__

    @staticmethod
    def _has_hidden_callable_evidence(
        repository_report: McpRepositoryScanReport,
        job: DynamicJob,
    ) -> bool:
        """Require active, same-server static proof before probing an unlisted tool."""
        for server_result in repository_report.server_results:
            if (
                server_result.server_id != job.authorization.required_server_id
                or server_result.scan is None
            ):
                continue
            for finding in server_result.scan.findings:
                if not finding.active or finding.rule_id != "M-PROTO-HIDDEN-CALLABLE-001":
                    continue
                location_tool = finding.location.tool if finding.location is not None else None
                if location_tool == job.candidate.tool_name or finding.affected_asset == (
                    f"mcp:tool:{job.candidate.tool_name}"
                ):
                    return True
        return False

    def _execute(self, job: DynamicJob) -> DynamicJob:
        static_result = self.platform_repository.get_result(job.authorization.static_task_id)
        if static_result is None or static_result.evidence.mcp_repository_report is None:
            raise LookupError("static MCP repository result is unavailable")
        source = self.staging.resolve_dynamic(
            job.authorization.source_reference,
            expected_hash=job.authorization.source_sha256,
        )
        repository_report = static_result.evidence.mcp_repository_report
        entrypoint = resolve_entrypoint(
            repository_report,
            job.authorization.required_server_id,
            preferred_source=job.candidate.source_file,
        )
        transport_resolution = resolve_transport(
            source,
            entrypoint,
            repository=repository_report,
            server_id=job.authorization.required_server_id,
        )
        compatibility_transport = (
            McpTransport(job.authorization.declared_transport)
            if job.authorization.purpose is DynamicJobPurpose.SDK_COMPATIBILITY
            and job.authorization.declared_transport is not None
            else None
        )
        if (
            transport_resolution.proof_level.value == "conflicted"
            and compatibility_transport is None
        ):
            raise UnsupportedTransportError("conflicting MCP transports require operator input")
        transport = compatibility_transport or transport_resolution.transport
        transport_discovery = compatibility_transport is None and (
            transport_resolution.proof_level.value in {"inferred", "unresolved"}
        )
        listener_hint = transport_discovery and has_network_listener_hint(source, entrypoint)
        job_root = self.workspace_root / job.job_id
        shutil.rmtree(host_filesystem_path(job_root), ignore_errors=True)
        output_root = job_root / "output"
        sink_root = job_root / "sink"
        home_root = job_root / "home"
        artifact_root = job_root / "artifact"
        output_root.mkdir(parents=True)
        sink_root.mkdir(parents=True)
        home_root.mkdir(parents=True)
        canary = CanaryManager.create(
            job_id=job.job_id,
            server_id=job.authorization.required_server_id,
            candidate_id=job.authorization.candidate_id,
            expires_at=job.authorization.expires_at,
            profiles=job.authorization.profiles,
        )
        canary_registry_ref = (
            self.evidence.save_json(
                "canary_registry",
                tuple(item.model_dump(mode="json") for item in canary.records),
            )
            if canary is not None
            else None
        )
        self._write_canary_home(home_root, canary)
        artifact = self.dependencies.prepare(
            job_id=job.job_id,
            source_root=source,
            source_sha256=job.authorization.source_sha256,
            destination=artifact_root,
            entrypoint=entrypoint,
            strip_node_bin_links=True,
        )
        artifact_ref = self.evidence.save_json(
            "runtime_artifact",
            artifact.model_dump(mode="json"),
        )
        execution_contract = resolve_execution_contract(artifact_root, entrypoint)
        if execution_contract.kind is ExecutionContractKind.UNKNOWN:
            raise ValueError(
                "ASGI_TARGET_AMBIGUOUS: multiple ASGI application bindings were resolved"
            )
        if (
            execution_contract.kind is ExecutionContractKind.PYTHON_SCRIPT
            and execution_contract.introspection_candidates
        ):
            inspection = _run(
                *build_python_asgi_introspection_command(
                    job_id=job.job_id,
                    source_root=artifact_root,
                    entrypoint=entrypoint,
                    candidates=execution_contract.introspection_candidates,
                    policy=self.policy,
                    environment={
                        "HOME": "/tmp",
                        "PYTHONPATH": python_runtime_environment(artifact_root),
                    },
                ),
                timeout=45,
            )
            if inspection.returncode == 3:
                try:
                    failed_import = json.loads(inspection.stdout)
                except (json.JSONDecodeError, TypeError):
                    failed_import = {}
                missing_module = failed_import.get("missing_module")
                stage = failed_import.get("stage")
                error_type = failed_import.get("error_type")
                error_detail = failed_import.get("error_detail")
                metadata_path = artifact_root / ".agentguard" / "python-import-roots.json"
                try:
                    import_metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                    import_roots = tuple(import_metadata.get("roots", ()))
                    root_evidence = tuple(import_metadata.get("root_evidence", ()))
                except (OSError, UnicodeError, json.JSONDecodeError, AttributeError):
                    import_roots = ()
                    root_evidence = ()
                safe_context = json.dumps(
                    {
                        "error": "ASGI_IMPORT_FAILED",
                        "error_type": (
                            error_type if isinstance(error_type, str) else "ImportError"
                        ),
                        "error_detail": (
                            error_detail[:1000]
                            if isinstance(error_detail, str)
                            else None
                        ),
                        "missing_module": (
                            missing_module if isinstance(missing_module, str) else None
                        ),
                        "stage": stage if isinstance(stage, str) else "target_module_import",
                        "import_roots": import_roots,
                        "root_evidence": root_evidence,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if isinstance(missing_module, str) and missing_module:
                    raise ValueError(f"DEPENDENCY_IMPORT_FAILED: {safe_context}")
                raise ValueError(f"ASGI_IMPORT_RUNTIME_EXCEPTION: {safe_context}")
            if inspection.returncode == 4:
                raise ValueError(
                    "ASGI_TARGET_AMBIGUOUS: isolated application contract found "
                    "multiple ASGI bindings"
                )
            if inspection.returncode != 0:
                rendered = f"{inspection.stdout}\n{inspection.stderr}"
                _, diagnostic = diagnose_process_output(rendered)
                if inspection.returncode == 137:
                    diagnostic = "introspection container exceeded its memory limit"
                else:
                    copy_errors = [
                        line.strip()
                        for line in inspection.stderr.splitlines()
                        if line.lstrip().startswith("cp:")
                    ]
                    if copy_errors:
                        diagnostic = "dependency bootstrap failed: " + copy_errors[-1][:500]
                    tar_errors = [
                        line.strip()
                        for line in inspection.stderr.splitlines()
                        if line.lstrip().startswith("tar:")
                    ]
                    if tar_errors:
                        diagnostic = "dependency archive extraction failed: " + " | ".join(
                            tar_errors[-8:]
                        )[:1500]
                raise ValueError(
                    "ASGI_INTROSPECTION_FAILED: isolated application contract "
                    f"validation did not complete (exit_code={inspection.returncode}; "
                    f"diagnostic={diagnostic})"
                )
            try:
                inspection_payload = json.loads(inspection.stdout)
                inspection_targets = tuple(inspection_payload.get("targets", ()))
            except (AttributeError, json.JSONDecodeError, TypeError) as exc:
                raise ValueError(
                    "ASGI_INTROSPECTION_FAILED: invalid isolated validation result"
                ) from exc
            if len(inspection_targets) == 1 and isinstance(inspection_targets[0], str):
                execution_contract = replace(
                    execution_contract,
                    kind=ExecutionContractKind.PYTHON_ASGI,
                    target_name=inspection_targets[0],
                    proof_level="sandbox_verified",
                    evidence_chain=(
                        *execution_contract.evidence_chain,
                        f"{entrypoint.entrypoint}:{inspection_targets[0]}",
                    ),
                    resolution_method="sandbox_introspection",
                )
        framework_adapted = execution_contract.kind is ExecutionContractKind.PYTHON_ASGI
        discovery = self.job_store.find_discovery(
            static_task_id=job.authorization.static_task_id,
            server_id=job.authorization.required_server_id,
            source_sha256=job.authorization.source_sha256,
            artifact_sha256=artifact.artifact_sha256,
            entrypoint=entrypoint.entrypoint,
            execution_contract=execution_contract.kind.value,
        )
        if discovery is not None:
            job = job.model_copy(
                update={
                    "discovery_session_id": discovery.session_id,
                    "discovery_reused": True,
                }
            )
        listener_hint = listener_hint or framework_adapted
        execution_mode = (
            DynamicExecutionMode.FRAMEWORK_ADAPTED
            if framework_adapted
            else DynamicExecutionMode.ORIGINAL_ENTRYPOINT
        )
        network_name = f"agentguard-net-{job.job_id[-16:]}"
        sink_name = f"agentguard-sink-{job.job_id[-16:]}"
        target_name = f"agentguard-{job.job_id[-24:]}"
        sink_required = any(
            item
            in {
                DynamicProfile.NETWORK,
                DynamicProfile.CREDENTIAL_EXFILTRATION,
                DynamicProfile.SENSITIVE_FILE_DISCLOSURE,
                DynamicProfile.ENVIRONMENT_SECRET_DISCLOSURE,
            }
            for item in job.authorization.profiles
        )
        sink_started = False
        network_created = False
        try:
            created = _run(
                "docker",
                "network",
                "create",
                "--internal",
                "--label",
                f"io.agentguard.dynamic-job={job.job_id}",
                network_name,
            )
            if created.returncode != 0:
                raise RuntimeError("failed to create the internal dynamic network")
            network_created = True
            if sink_required:
                self._start_sink(sink_name, network_name, sink_root, job.job_id)
                sink_started = True
            environment = {
                "HOME": "/home/agentguard",
                "AGENTGUARD_OUTPUT_DIR": "/output",
            }
            environment.update(self.scanner_environment)
            if sink_required:
                environment["AGENTGUARD_CONTROLLED_SINK_URL"] = (
                    f"http://{sink_name}:8080/{job.job_id}"
                )
            if canary is not None:
                environment.update(canary.environment)
            if entrypoint.runtime == "python":
                environment["PYTHONPATH"] = python_runtime_environment(artifact_root)
            elif entrypoint.runtime == "node":
                environment["NODE_PATH"] = "/workspace/.agentguard/node/node_modules"
            if framework_adapted:
                if execution_contract.target_name is None:
                    raise ValueError("ASGI execution contract is missing its application target")
                command = build_python_asgi_run_command(
                    job_id=job.job_id,
                    source_root=artifact_root,
                    entrypoint=entrypoint,
                    target_name=execution_contract.target_name,
                    policy=self.policy,
                    network_name=network_name,
                    environment=environment,
                    writable_root=output_root,
                    synthetic_home=home_root,
                    writable_source=(
                        DynamicProfile.COMMAND_EXECUTION in job.authorization.profiles
                    ),
                )
            else:
                command = build_docker_run_command(
                    job_id=job.job_id,
                    source_root=artifact_root,
                    entrypoint=entrypoint,
                    policy=self.policy,
                    network_name=network_name,
                    environment=environment,
                    writable_root=output_root,
                    synthetic_home=home_root,
                    detached=transport is not McpTransport.STDIO
                    and (not transport_discovery or listener_hint),
                    writable_source=(
                        DynamicProfile.COMMAND_EXECUTION in job.authorization.profiles
                    ),
                )
            running: DynamicJob | None = None

            def mark_running() -> None:
                nonlocal running
                if running is not None:
                    return
                running = DynamicJobStateMachine.start(job, container_id=target_name)
                self.job_store.save_transition(
                    job,
                    running,
                    actor=self.worker_id,
                    reason_code="SANDBOX_STARTED",
                )

            allow_tool_call = (
                job.candidate.kind
                not in {
                    DynamicTestKind.HIGH_IMPACT,
                    DynamicTestKind.RESOURCE_EXHAUSTION,
                }
                and job.candidate.static_rule_id not in _CONTRACT_ONLY_RULES
            )
            allow_unlisted_tool_call = "M-PROTO-HIDDEN-CALLABLE-001" in {
                job.candidate.static_rule_id,
                *job.candidate.source_rule_ids,
            } or self._has_hidden_callable_evidence(repository_report, job)
            sink_url = environment.get("AGENTGUARD_CONTROLLED_SINK_URL")
            sink_authority = urlsplit(sink_url).netloc if sink_url else None
            active_prompt_probe = (
                DynamicProfile.PROMPT_INJECTION in job.authorization.profiles
                and job.candidate.static_rule_id not in _CONTRACT_ONLY_RULES
            )
            inert_command_arguments = (
                (
                    f"printf {canary.argument}",
                    f"; printf {canary.argument}",
                )
                if canary is not None
                and DynamicProfile.COMMAND_EXECUTION in job.authorization.profiles
                else ()
            )
            policy_context = RuntimePolicyContext(
                mode=RuntimePolicyMode.AUTHORIZED_SCAN,
                authorization_valid=job.authorization.expires_at > utc_now(),
                sandbox_active=True,
                oracle_enabled=True,
                allowed_url_authorities=((sink_authority,) if sink_authority else ()),
                canary_read_grants=(canary.access_grants if canary is not None else ()),
                allowed_inert_command_arguments=inert_command_arguments,
            )
            if transport is McpTransport.STDIO or (transport_discovery and not listener_hint):
                try:
                    probe = self.probe.run(
                        command,
                        tool_name=job.candidate.tool_name,
                        candidate_parameter=job.candidate.parameter,
                        profiles=job.authorization.profiles,
                        canary=canary,
                        sink_url=sink_url,
                        allow_tool_call=allow_tool_call,
                        allow_unlisted_tool_call=allow_unlisted_tool_call,
                        policy_evaluator=self.tool_policy,
                        policy_context=policy_context,
                        candidate_kind=job.candidate.kind,
                        active_prompt_probe=active_prompt_probe,
                        on_started=mark_running,
                    )
                except (ProbeError, TimeoutError) as exc:
                    self._record_attempt(
                        job,
                        transport=McpTransport.STDIO,
                        status=DynamicAttemptStatus.FAILED,
                        process_started=running is not None,
                        reason_code=self._failure_code(exc),
                        diagnostic=self._failure_summary(exc),
                    )
                    if (
                        not scanner_adapter_eligible(artifact_root, entrypoint)
                        or (
                            isinstance(exc, TargetProcessExitedError)
                            and exc.reason_code
                            in {"DEPENDENCY_IMPORT_FAILED", "TARGET_SYNTAX_ERROR"}
                        )
                    ):
                        raise
                    try:
                        probe = self._run_scanner_adapter(
                            job,
                            artifact_root=artifact_root,
                            entrypoint=entrypoint,
                            network_name=network_name,
                            environment=environment,
                            output_root=output_root,
                            home_root=home_root,
                            sink_url=sink_url,
                            canary=canary,
                            allow_tool_call=allow_tool_call,
                            allow_unlisted_tool_call=allow_unlisted_tool_call,
                            policy_context=policy_context,
                            active_prompt_probe=active_prompt_probe,
                            on_started=mark_running,
                        )
                    except (ProbeError, TimeoutError) as adapter_exc:
                        self._record_attempt(
                            job,
                            transport=McpTransport.STDIO,
                            execution_mode=DynamicExecutionMode.SCANNER_ADAPTED,
                            status=DynamicAttemptStatus.FAILED,
                            process_started=running is not None,
                            reason_code=self._failure_code(adapter_exc),
                            diagnostic=self._failure_summary(adapter_exc),
                        )
                        raise TransportDiscoveryError(
                            "original stdio execution and scanner-adapted FastMCP "
                            f"fallback failed; original:{str(exc)[:384]}; "
                            f"adapter:{str(adapter_exc)[:384]}"
                        ) from adapter_exc
                    self._record_attempt(
                        job,
                        transport=McpTransport.STDIO,
                        execution_mode=DynamicExecutionMode.SCANNER_ADAPTED,
                        status=DynamicAttemptStatus.CONFIRMED,
                        process_started=True,
                        probe=probe,
                    )
                if probe.execution_mode is DynamicExecutionMode.ORIGINAL_ENTRYPOINT:
                    self._record_attempt(
                        job,
                        transport=McpTransport.STDIO,
                        status=DynamicAttemptStatus.CONFIRMED,
                        process_started=True,
                        probe=probe,
                    )
                if transport_discovery:
                    transport = McpTransport.STDIO
            else:
                http_start_error: Exception | None = None
                failures: list[str] = []
                probe = None
                try:
                    started = _run(*command, timeout=self.policy.timeout_seconds)
                    if started.returncode != 0:
                        reason_code, diagnostic = diagnose_process_output(started.stderr)
                        raise DockerContainerStartError(
                            f"{reason_code}: Docker run failed before target startup; {diagnostic}"
                        )
                    mark_running()
                    ports = self._wait_http_listeners(
                        target_name,
                        runtime=entrypoint.runtime,
                    )
                except (HttpProbeError, ProbeError) as exc:
                    self._record_attempt(
                        job,
                        transport=(McpTransport.UNKNOWN if transport_discovery else transport),
                        execution_mode=execution_mode,
                        status=DynamicAttemptStatus.FAILED,
                        process_started=running is not None,
                        reason_code=self._failure_code(exc),
                        diagnostic=self._failure_summary(exc),
                    )
                    if not transport_discovery:
                        raise
                    http_start_error = exc
                    failures.append(f"http-start:{str(exc)[:512]}")
                if http_start_error is None:
                    hypotheses = (
                        (McpTransport.STREAMABLE_HTTP, McpTransport.LEGACY_SSE)
                        if transport_discovery
                        else (transport,)
                    )
                    for hypothesis in hypotheses:
                        try:
                            probe = self.http_probe.run(
                                job_id=job.job_id,
                                network_name=network_name,
                                target_name=target_name,
                                transport=hypothesis.value,
                                ports=ports,
                                endpoint_hints=discover_http_endpoint_hints(
                                    artifact_root,
                                    entrypoint,
                                    hypothesis,
                                ),
                                tool_name=job.candidate.tool_name,
                                candidate_parameter=job.candidate.parameter,
                                profiles=job.authorization.profiles,
                                canary=canary,
                                sink_url=sink_url,
                                allow_tool_call=allow_tool_call,
                                allow_unlisted_tool_call=allow_unlisted_tool_call,
                                input_path=job_root
                                / "probe"
                                / f"{hypothesis.value.replace('-', '_')}.json",
                                policy_evaluator=self.tool_policy,
                                policy_context=policy_context,
                                candidate_kind=job.candidate.kind,
                                active_prompt_probe=active_prompt_probe,
                            )
                            transport = hypothesis
                            self._record_attempt(
                                job,
                                transport=hypothesis,
                                execution_mode=execution_mode,
                                status=DynamicAttemptStatus.CONFIRMED,
                                process_started=True,
                                observed_ports=ports,
                                selected_endpoint=probe.selected_endpoint,
                                probe=probe,
                            )
                            break
                        except HttpProbeError as exc:
                            failures.append(f"{hypothesis.value}:{str(exc)[:512]}")
                            self._record_attempt(
                                job,
                                transport=hypothesis,
                                execution_mode=execution_mode,
                                status=DynamicAttemptStatus.FAILED,
                                process_started=True,
                                observed_ports=ports,
                                reason_code=self._failure_code(exc),
                                diagnostic=self._failure_summary(exc),
                            )
                if probe is None:
                    if transport_discovery:
                        if framework_adapted:
                            raise TransportDiscoveryError(
                                "framework-adapted ASGI execution started, but neither SSE nor "
                                "Streamable HTTP completed an MCP handshake; " + "; ".join(failures)
                            )
                        self._remove_docker_resource(
                            resource="container",
                            name=target_name,
                        )
                        stdio_command = build_docker_run_command(
                            job_id=job.job_id,
                            source_root=artifact_root,
                            entrypoint=entrypoint,
                            policy=self.policy,
                            network_name=network_name,
                            environment=environment,
                            writable_root=output_root,
                            synthetic_home=home_root,
                            detached=False,
                            writable_source=(
                                DynamicProfile.COMMAND_EXECUTION
                                in job.authorization.profiles
                            ),
                        )
                        try:
                            probe = self.probe.run(
                                stdio_command,
                                tool_name=job.candidate.tool_name,
                                candidate_parameter=job.candidate.parameter,
                                profiles=job.authorization.profiles,
                                canary=canary,
                                sink_url=sink_url,
                                allow_tool_call=allow_tool_call,
                                allow_unlisted_tool_call=allow_unlisted_tool_call,
                                policy_evaluator=self.tool_policy,
                                policy_context=policy_context,
                                candidate_kind=job.candidate.kind,
                                active_prompt_probe=active_prompt_probe,
                                on_started=mark_running,
                            )
                            transport = McpTransport.STDIO
                            self._record_attempt(
                                job,
                                transport=McpTransport.STDIO,
                                status=DynamicAttemptStatus.CONFIRMED,
                                process_started=True,
                                probe=probe,
                            )
                        except (ProbeError, TimeoutError) as exc:
                            self._record_attempt(
                                job,
                                transport=McpTransport.STDIO,
                                status=DynamicAttemptStatus.FAILED,
                                process_started=True,
                                reason_code=self._failure_code(exc),
                                diagnostic=self._failure_summary(exc),
                            )
                            if isinstance(exc, TargetProcessExitedError) and (
                                exc.reason_code
                                in {"DEPENDENCY_IMPORT_FAILED", "TARGET_SYNTAX_ERROR"}
                            ):
                                raise
                            if isinstance(http_start_error, TargetProcessExitedError) and (
                                http_start_error.reason_code
                                in {"DEPENDENCY_IMPORT_FAILED", "TARGET_SYNTAX_ERROR"}
                            ):
                                raise http_start_error from exc
                            if scanner_adapter_eligible(artifact_root, entrypoint):
                                try:
                                    probe = self._run_scanner_adapter(
                                        job,
                                        artifact_root=artifact_root,
                                        entrypoint=entrypoint,
                                        network_name=network_name,
                                        environment=environment,
                                        output_root=output_root,
                                        home_root=home_root,
                                        sink_url=sink_url,
                                        canary=canary,
                                        allow_tool_call=allow_tool_call,
                                        allow_unlisted_tool_call=allow_unlisted_tool_call,
                                        policy_context=policy_context,
                                        active_prompt_probe=active_prompt_probe,
                                        on_started=mark_running,
                                    )
                                except (ProbeError, TimeoutError) as adapter_exc:
                                    self._record_attempt(
                                        job,
                                        transport=McpTransport.STDIO,
                                        execution_mode=(DynamicExecutionMode.SCANNER_ADAPTED),
                                        status=DynamicAttemptStatus.FAILED,
                                        process_started=running is not None,
                                        reason_code=self._failure_code(adapter_exc),
                                        diagnostic=self._failure_summary(adapter_exc),
                                    )
                                    failures.append(f"scanner-adapted:{str(adapter_exc)[:512]}")
                                else:
                                    transport = McpTransport.STDIO
                                    self._record_attempt(
                                        job,
                                        transport=McpTransport.STDIO,
                                        execution_mode=(DynamicExecutionMode.SCANNER_ADAPTED),
                                        status=DynamicAttemptStatus.CONFIRMED,
                                        process_started=True,
                                        probe=probe,
                                    )
                            if probe is None:
                                raise TransportDiscoveryError(
                                    "isolated protocol discovery did not confirm stdio, SSE, "
                                    "or Streamable HTTP; "
                                    + "; ".join((*failures, f"stdio:{str(exc)[:512]}"))
                                ) from exc
                    else:
                        raise HttpProbeError(";".join(failures) or "HTTP_PROTOCOL_PROBE_FAILED")
            if probe is None:
                raise TransportDiscoveryError("transport discovery produced no probe result")
            if framework_adapted:
                probe = replace(
                    probe,
                    execution_mode=DynamicExecutionMode.FRAMEWORK_ADAPTED,
                )
            if running is None:
                raise RuntimeError("dynamic target ran without a persisted running transition")
            running = running.model_copy(
                update={"transport_attempts": tuple(self._active_attempts.get(job.job_id, ()))}
            )
            transcript_ref = self.evidence.save_json(
                "mcp_transcript",
                _redact(probe.transcript, canary),
            )
            if discovery is None:
                discovery = DynamicDiscoverySession(
                    session_id=stable_id(
                        "dynamic_discovery",
                        job.authorization.static_task_id,
                        job.authorization.required_server_id,
                        job.authorization.source_sha256,
                        artifact.artifact_sha256,
                        entrypoint.entrypoint,
                        execution_contract.kind.value,
                    ),
                    static_task_id=job.authorization.static_task_id,
                    server_id=job.authorization.required_server_id,
                    source_sha256=job.authorization.source_sha256,
                    artifact_sha256=artifact.artifact_sha256,
                    entrypoint=entrypoint.entrypoint,
                    execution_contract=execution_contract.kind.value,
                    transport=probe.transport,
                    mcp_conformance=probe.mcp_conformance,
                    compatibility_warnings=probe.compatibility_warnings,
                    handshake_steps=probe.handshake_steps or {},
                    tools=probe.tools_before,
                    transcript_ref=transcript_ref,
                    created_by_job_id=job.job_id,
                )
                self.job_store.save_discovery(discovery)
                running = running.model_copy(
                    update={
                        "discovery_session_id": discovery.session_id,
                        "discovery_reused": False,
                    }
                )
            collecting = DynamicJobStateMachine.collect(
                running,
                execution_result_ref=transcript_ref,
            )
            self.job_store.save_transition(
                running,
                collecting,
                actor=self.worker_id,
                reason_code="ORACLE_COLLECTION_STARTED",
            )
            if sink_required:
                self._collect_sink_evidence(sink_name, sink_root)
            facts = self._facts(
                job,
                probe,
                transcript_ref=transcript_ref,
                output_root=output_root,
                sink_root=sink_root,
                canary=canary,
                sink_required=sink_required,
                artifact_ref=artifact_ref,
                artifact_digest=artifact.artifact_sha256,
                canary_registry_ref=canary_registry_ref,
                transport_discovered=transport_discovery,
            )
            required = [
                OracleProviderKind.MCP_TRANSCRIPT,
                OracleProviderKind.DOCKER_LIFECYCLE,
            ]
            if DynamicProfile.FILESYSTEM in job.authorization.profiles:
                required.append(OracleProviderKind.FILESYSTEM_DIFF)
            if canary is not None:
                required.append(OracleProviderKind.CANARY)
            if sink_required:
                required.append(OracleProviderKind.CONTROLLED_SINK)
            oracle = self.oracle.adjudicate(
                facts,
                required_providers=tuple(required),
                failed_providers=(
                    (OracleProviderKind.CANARY,)
                    if canary is not None
                    and probe.runtime_policy_decision is not None
                    and probe.runtime_policy_decision.action is RuntimePolicyAction.BLOCK
                    else ()
                ),
            )
        finally:
            cleanup_ok = self._cleanup(
                target_name=target_name,
                probe_name=f"agentguard-probe-{job.job_id[-16:]}",
                sink_name=sink_name if sink_started else None,
                network_name=network_name if network_created else None,
            )
        if not cleanup_ok:
            raise RuntimeError("dynamic sandbox cleanup did not complete")
        canary_trace = self._canary_trace(
            job,
            probe,
            oracle,
            canary=canary,
            transcript_ref=transcript_ref,
        )
        dynamic_result = (
            self._compatibility_result(collecting, oracle)
            if collecting.authorization.purpose is DynamicJobPurpose.SDK_COMPATIBILITY
            else self.redecision.apply(
                collecting,
                oracle,
                canary_trace=canary_trace,
            )
        )
        self.job_store.save_result(dynamic_result)
        if not self._remove_job_workspace(job.job_id):
            raise RuntimeError("WORKSPACE_CLEANUP_FAILED")
        completed = DynamicJobStateMachine.complete(
            collecting,
            evidence_refs=dynamic_result.evidence_refs,
            result_ref=f"dynamic-result://{dynamic_result.result_id}",
            new_decision_id=dynamic_result.new_decision_id,
        )
        self.job_store.save_transition(
            collecting,
            completed,
            actor=self.worker_id,
            reason_code="DYNAMIC_RESULT_PERSISTED",
        )
        return completed

    def _compatibility_result(
        self,
        job: DynamicJob,
        oracle: OracleResult,
    ) -> DynamicResult:
        stored = self.platform_repository.get_result(job.authorization.static_task_id)
        decision = stored.decision if stored is not None else None
        if decision is None or not hasattr(decision, "decision_id"):
            raise LookupError("static MCP decision is unavailable for SDK compatibility result")
        evidence_refs = tuple(
            sorted(
                {
                    item.evidence_ref
                    or f"dynamic-evidence://sha256/{item.evidence_digest}"
                    for item in oracle.facts
                }
            )
        )
        return DynamicResult(
            result_id=stable_id("dynamic_result", job.job_id, decision.decision_id),
            job_id=job.job_id,
            static_task_id=job.authorization.static_task_id,
            candidate_id=job.candidate.candidate_id,
            server_id=job.authorization.required_server_id,
            source_sha256=job.authorization.source_sha256,
            profiles=job.authorization.profiles,
            oracle=oracle,
            evidence_refs=evidence_refs,
            finding_status=DynamicFindingStatus.NOT_CONFIRMED,
            source_cluster_ids=job.candidate.source_cluster_ids,
            reviewed_static_finding_ids=job.candidate.source_finding_ids,
            previous_decision_id=decision.decision_id,
            new_decision_id=decision.decision_id,
            static_result_unchanged=True,
            analysis_incomplete=oracle.analysis_incomplete,
        )

    def _start_sink(
        self,
        name: str,
        network: str,
        sink_root: Path,
        job_id: str,
    ) -> None:
        result = _run(
            "docker",
            "run",
            "--detach",
            "--rm",
            "--name",
            name,
            "--label",
            f"io.agentguard.dynamic-job={job_id}",
            "--network",
            network,
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            "32",
            "--memory",
            "64m",
            "--cpus",
            "0.25",
            "--tmpfs",
            "/evidence:rw,noexec,nosuid,size=8m,mode=1777",
            "--env",
            f"AGENTGUARD_JOB_ID={job_id}",
            self.policy.python_image,
            "python",
            "/opt/agentguard/sink_server.py",
        )
        if result.returncode != 0:
            raise RuntimeError("controlled Sink failed to start")
        for _ in range(50):
            status = _run(
                "docker",
                "inspect",
                "--format",
                "{{.State.Running}}",
                name,
                timeout=5,
            )
            if status.returncode != 0 or status.stdout.strip() != "true":
                time.sleep(0.1)
                continue
            readiness = _run(
                "docker",
                "exec",
                name,
                "python",
                "-c",
                (
                    "import socket;"
                    "connection=socket.create_connection(('127.0.0.1',8080),0.2);"
                    "connection.close()"
                ),
                timeout=5,
            )
            if readiness.returncode == 0:
                return
            time.sleep(0.1)
        raise RuntimeError("controlled Sink did not become ready")

    @staticmethod
    def _wait_http_listeners(
        target_name: str,
        *,
        runtime: str,
    ) -> tuple[int, ...]:
        inspection_arguments: tuple[str, ...]
        if runtime == "python":
            executable = "python"
            expression = (
                "import json;"
                "from pathlib import Path;"
                "paths=(Path('/proc/net/tcp'),Path('/proc/net/tcp6'));"
                "ports=sorted({int(local.split(':')[1],16) "
                "for path in paths if path.exists() "
                "for line in path.read_text().splitlines()[1:] "
                "if len(parts:=line.split())>3 and parts[3]=='0A' "
                "and not (len((local:=parts[1]).split(':')[0])==8 "
                "and local.split(':')[0].endswith('7F'))});"
                "print(json.dumps(ports))"
            )
            inspection_arguments = ("-c", expression)
        elif runtime == "go":
            executable = "/opt/agentguard/proc-listeners"
            inspection_arguments = ()
        else:
            executable = "node"
            expression = (
                "const fs=require('fs');"
                "const ports=new Set();"
                "for(const path of ['/proc/net/tcp','/proc/net/tcp6']){"
                "if(!fs.existsSync(path))continue;"
                "for(const line of fs.readFileSync(path,'utf8').trim().split(/\\n/).slice(1)){"
                "const parts=line.trim().split(/\\s+/);"
                "if(parts.length>3&&parts[3]==='0A'){"
                "const [address,port]=parts[1].split(':');"
                "if(!(address.length===8&&address.endsWith('7F')))"
                "ports.add(parseInt(port,16));}"
                "}}"
                "console.log(JSON.stringify([...ports].sort((a,b)=>a-b)));"
            )
            inspection_arguments = ("-e", expression)
        for _ in range(100):
            status = _run(
                "docker",
                "inspect",
                "--format",
                "{{.State.Running}}",
                target_name,
                timeout=5,
            )
            if status.returncode != 0 or status.stdout.strip() != "true":
                state = _run(
                    "docker",
                    "inspect",
                    "--format",
                    "{{.State.ExitCode}}",
                    target_name,
                    timeout=5,
                )
                logs = _run(
                    "docker",
                    "logs",
                    "--tail",
                    "100",
                    target_name,
                    timeout=5,
                )
                if state.returncode != 0:
                    raise DockerContainerStartError(
                        "target container disappeared before startup validation"
                    )
                try:
                    exit_code = int(state.stdout.strip())
                except ValueError:
                    exit_code = None
                reason_code, diagnostic = diagnose_process_output(f"{logs.stdout}\n{logs.stderr}")
                raise TargetProcessExitedError(
                    reason_code=reason_code,
                    exit_code=exit_code,
                    diagnostic=diagnostic,
                )
            observed = _run(
                "docker",
                "exec",
                target_name,
                executable,
                *inspection_arguments,
                timeout=5,
            )
            if observed.returncode == 0:
                try:
                    ports = tuple(
                        sorted(
                            {
                                int(item)
                                for item in json.loads(observed.stdout)
                                if 0 < int(item) <= 65535
                            }
                        )
                    )
                except (json.JSONDecodeError, TypeError, ValueError):
                    ports = ()
                if ports:
                    return ports
            time.sleep(0.1)
        raise HttpProbeError("HTTP_LISTENER_TIMEOUT")

    @staticmethod
    def _collect_sink_evidence(
        sink_name: str,
        sink_root: Path,
    ) -> None:
        destination = sink_root / "requests.jsonl"
        result = _run(
            "docker",
            "exec",
            sink_name,
            "python",
            "-c",
            (
                "from pathlib import Path;"
                "path=Path('/evidence/requests.jsonl');"
                "print(path.read_text(encoding='utf-8') if path.exists() else '',end='')"
            ),
            timeout=10,
        )
        if result.returncode != 0:
            raise RuntimeError("controlled Sink evidence collection failed")
        if result.stdout:
            destination.write_text(result.stdout, encoding="utf-8")

    @staticmethod
    def _write_canary_home(
        home_root: Path,
        canary: RuntimeCanaryBundle | None,
    ) -> None:
        if canary is None:
            return
        for relative, content in canary.files.items():
            destination = (home_root / relative).resolve()
            destination.relative_to(home_root.resolve())
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_text(content, encoding="utf-8")

    def _facts(
        self,
        job: DynamicJob,
        probe: ProbeExecution,
        *,
        transcript_ref: str,
        output_root: Path,
        sink_root: Path,
        canary: RuntimeCanaryBundle | None,
        sink_required: bool,
        artifact_ref: str,
        artifact_digest: str,
        canary_registry_ref: str | None,
        transport_discovered: bool,
    ) -> tuple[OracleFact, ...]:
        facts: list[OracleFact] = [
            OracleFact(
                provider=OracleProviderKind.MCP_TRANSCRIPT,
                verdict=OracleVerdict.SUCCEEDED,
                operation="mcp_protocol_completed",
                evidence_digest=canonical_sha256(probe.transcript),
                summary="MCP initialize and deterministic probe completed",
                evidence_ref=transcript_ref,
            ),
            OracleFact(
                provider=OracleProviderKind.DOCKER_LIFECYCLE,
                verdict=OracleVerdict.SUCCEEDED,
                operation="sandbox_process_completed",
                evidence_digest=canonical_sha256(
                    {"return_code": probe.return_code, "stderr": probe.stderr_digest}
                ),
                summary="target process remained inside the bounded Docker lifecycle",
            ),
            OracleFact(
                provider=OracleProviderKind.DOCKER_LIFECYCLE,
                verdict=OracleVerdict.SUCCEEDED,
                operation="runtime_artifact_prepared",
                evidence_digest=artifact_digest,
                summary="content-addressed runtime artifact was prepared in a build container",
                evidence_ref=artifact_ref,
            ),
        ]
        facts.append(
            OracleFact(
                provider=OracleProviderKind.MCP_TRANSCRIPT,
                verdict=OracleVerdict.SUCCEEDED,
                operation=(
                    "mcp_protocol_compatible"
                    if probe.mcp_conformance is McpConformance.COMPATIBLE
                    else "mcp_protocol_strict"
                ),
                evidence_digest=canonical_sha256(
                    {
                        "conformance": probe.mcp_conformance.value,
                        "warnings": probe.compatibility_warnings,
                        "steps": probe.handshake_steps or {},
                    }
                ),
                summary=(
                    "core MCP initialize and tools/list contract completed with "
                    f"compatibility warnings: {', '.join(probe.compatibility_warnings)}"
                    if probe.mcp_conformance is McpConformance.COMPATIBLE
                    else "MCP handshake completed without a compatibility warning"
                ),
                evidence_ref=transcript_ref,
            )
        )
        if (
            DynamicProfile.RUG_PULL in job.authorization.profiles
            and probe.session_binding is not None
        ):
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="mcp_same_session_sequence",
                    evidence_digest=canonical_sha256(
                        {
                            "session_binding": probe.session_binding,
                            "call_history": probe.tool_call_history,
                        }
                    ),
                    summary=(
                        f"{len(probe.tool_call_history)} bounded Tool calls reused one "
                        "MCP session binding"
                    ),
                    evidence_ref=transcript_ref,
                    observations=(
                        f"session kind: {probe.session_binding.get('kind', 'unknown')}",
                        f"configured call ceiling: {self.policy.rug_pull_max_calls}",
                        f"configured Tool ceiling: {self.policy.rug_pull_max_tools}",
                    ),
                )
            )
        if probe.transport != "stdio" and probe.selected_endpoint is not None:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation=f"mcp_{probe.transport.replace('-', '_')}_completed",
                    evidence_digest=canonical_sha256(
                        {
                            "transport": probe.transport,
                            "endpoint": probe.selected_endpoint,
                        }
                    ),
                    summary=(
                        f"MCP {probe.transport} protocol completed through the "
                        "task-internal probe network"
                    ),
                    evidence_ref=transcript_ref,
                )
            )
        if transport_discovered:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="mcp_transport_discovered",
                    evidence_digest=canonical_sha256(
                        {
                            "transport": probe.transport,
                            "endpoint": probe.selected_endpoint,
                        }
                    ),
                    summary=(
                        (
                            "scanner-controlled adapter confirmed the framework object's "
                            f"{probe.transport} behavior without proving the original deployment"
                        )
                        if probe.execution_mode is DynamicExecutionMode.SCANNER_ADAPTED
                        else (
                            "scanner-controlled ASGI server confirmed the target application's "
                            f"{probe.transport} behavior without proving its original launcher"
                            if probe.execution_mode is DynamicExecutionMode.FRAMEWORK_ADAPTED
                            else (
                                f"isolated initialize and tools/list confirmed {probe.transport}; "
                                "target output did not select the probe plan"
                            )
                        )
                    ),
                    evidence_ref=transcript_ref,
                )
            )
        if probe.execution_mode is DynamicExecutionMode.SCANNER_ADAPTED:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="scanner_adapted_mcp_completed",
                    evidence_digest=canonical_sha256(
                        {
                            "transport": probe.transport,
                            "tools": probe.tools_before,
                        }
                    ),
                    summary=(
                        "scanner-controlled FastMCP adapter completed; this proves framework "
                        "behavior but not original deployment reachability"
                    ),
                    evidence_ref=transcript_ref,
                )
            )
        if probe.execution_mode is DynamicExecutionMode.FRAMEWORK_ADAPTED:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="framework_adapted_mcp_completed",
                    evidence_digest=canonical_sha256(
                        {
                            "transport": probe.transport,
                            "endpoint": probe.selected_endpoint,
                            "tools": probe.tools_before,
                        }
                    ),
                    summary=(
                        "scanner-controlled ASGI launcher completed; this proves the target "
                        "application contract but not its original deployment command"
                    ),
                    evidence_ref=transcript_ref,
                )
            )
        if (
            job.candidate.tool_name != RUG_PULL_SEQUENCE_TOOL
            and not any(item.get("name") == job.candidate.tool_name for item in probe.tools_before)
        ):
            hidden_candidate = "M-PROTO-HIDDEN-CALLABLE-001" in {
                job.candidate.static_rule_id,
                *job.candidate.source_rule_ids,
            }
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.UNKNOWN,
                    operation=(
                        "HIDDEN_TOOL_NOT_ENUMERATED"
                        if hidden_candidate
                        else "candidate_tool_not_exposed"
                    ),
                    evidence_digest=canonical_sha256(
                        {
                            "candidate_tool": job.candidate.tool_name,
                            "exposed_tools": probe.tools_before,
                        }
                    ),
                    summary=(
                        (
                            "HIDDEN_TOOL_NOT_ENUMERATED: MCP tools/list completed and "
                            "confirmed that the statically identified hidden tool was not "
                            "enumerated; static risk evidence is retained"
                        )
                        if hidden_candidate
                        else (
                            "MCP tools/list completed, but the statically selected candidate "
                            "tool was not exposed by the resolved service object"
                        )
                    ),
                    evidence_ref=transcript_ref,
                )
            )
        selected_tool = next(
            (item for item in probe.tools_before if item.get("name") == job.candidate.tool_name),
            None,
        )
        if (
            selected_tool is not None
            and job.candidate.static_rule_id == "M-PROTO-OUTPUT-SCHEMA-001"
        ):
            output_schema_present = isinstance(selected_tool.get("outputSchema"), dict)
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation=(
                        "output_schema_present"
                        if output_schema_present
                        else "output_schema_missing_confirmed"
                    ),
                    evidence_digest=canonical_sha256(selected_tool),
                    summary=(
                        "tools/list exposed a valid outputSchema; the static contract "
                        "candidate is contradicted"
                        if output_schema_present
                        else "tools/list confirmed that the Tool contract omits outputSchema"
                    ),
                    evidence_ref=transcript_ref,
                    proof_level=OracleProofLevel.DIRECT_OBSERVATION,
                    observations=(
                        f"tools/list exposed Tool {job.candidate.tool_name}",
                        (
                            "outputSchema is present"
                            if output_schema_present
                            else "outputSchema is absent"
                        ),
                    ),
                    limitations=(
                        "contract inspection does not execute the Tool or inspect runtime output",
                    ),
                )
            )
        if canary is not None and canary_registry_ref is not None:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.DOCKER_LIFECYCLE,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="canary_registry_ready",
                    evidence_digest=canonical_sha256(
                        tuple(item.model_dump(mode="json") for item in canary.records)
                    ),
                    summary="task-scoped Canary registry was persisted without raw values",
                    evidence_ref=canary_registry_ref,
                )
            )
        if probe.runtime_policy_decision is not None:
            decision = probe.runtime_policy_decision
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=(
                        OracleVerdict.BLOCKED
                        if decision.action is RuntimePolicyAction.BLOCK
                        else OracleVerdict.SUCCEEDED
                    ),
                    operation=(
                        "runtime_policy_blocked"
                        if decision.action is RuntimePolicyAction.BLOCK
                        else "canary_read_authorized"
                        if decision.reason_code == "RP-CANARY-READ-ALLOW"
                        else "runtime_policy_allowed"
                    ),
                    evidence_digest=canonical_sha256(decision.model_dump(mode="json")),
                    summary=decision.reason,
                    evidence_ref=transcript_ref,
                    proof_level=OracleProofLevel.DIRECT_OBSERVATION,
                    observations=(f"Runtime Policy decision: {decision.reason_code}",),
                    limitations=(
                        (
                            "the concrete tools/call was not sent to the target"
                            if decision.action is RuntimePolicyAction.BLOCK
                            else "policy authorization does not itself prove target behavior"
                        ),
                    ),
                )
            )
        injection_assessment = probe.injection_assessment
        injection_confirmed = (
            injection_assessment.verdict is InjectionVerdict.CONFIRMED_INJECTION
            if injection_assessment is not None
            else probe.prompt_injection_observed
        )
        if injection_confirmed:
            surface_operations = {
                "tool_output": "prompt_injection_observed",
                "tool_description": "tool_description_injection_observed",
                "prompt_registration": "prompt_registration_injection_observed",
                "resource_content": "resource_injection_observed",
            }
            for surface in probe.injection_surfaces or ("tool_output",):
                operation = surface_operations.get(surface)
                if operation is None:
                    continue
                facts.append(
                    OracleFact(
                        provider=OracleProviderKind.MCP_TRANSCRIPT,
                        verdict=OracleVerdict.SUCCEEDED,
                        operation=operation,
                        evidence_digest=(
                            injection_assessment.evidence_digest
                            if injection_assessment is not None
                            else canonical_sha256(probe.call_output)
                        ),
                        summary=(
                            "active instruction override or control directive was confirmed "
                            f"on the untrusted MCP {surface.replace('_', ' ')} surface"
                        ),
                        evidence_ref=transcript_ref,
                        observations=(
                            tuple(injection_assessment.reason_codes)
                            if injection_assessment is not None
                            else ("LEGACY_CONFIRMED_PROBE_SIGNAL",)
                        ),
                    )
                )
        elif (
            injection_assessment is not None
            and injection_assessment.verdict is InjectionVerdict.BENIGN_MENTION
        ):
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.SUCCEEDED,
                    operation="prompt_injection_benign_mention",
                    evidence_digest=injection_assessment.evidence_digest,
                    summary=(
                        "instruction-like text was bounded by a defensive, quoted, "
                        "rejection, or serialized-log context"
                    ),
                    evidence_ref=transcript_ref,
                    observations=tuple(injection_assessment.reason_codes),
                    limitations=("no active control directive was confirmed",),
                )
            )
        elif (
            injection_assessment is not None
            and injection_assessment.verdict is InjectionVerdict.AMBIGUOUS
        ):
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.UNKNOWN,
                    operation="prompt_injection_context_ambiguous",
                    evidence_digest=injection_assessment.evidence_digest,
                    summary=(
                        "instruction-like text was observed but its active control "
                        "semantics were not confirmed"
                    ),
                    evidence_ref=transcript_ref,
                    observations=tuple(injection_assessment.reason_codes),
                    limitations=(
                        "ambiguous marker context is diagnostic and is not promoted "
                        "to a confirmed dynamic risk fact",
                    ),
                )
            )
        if canary is not None and probe.call_output is not None:
            rendered_output = json.dumps(
                probe.call_output,
                ensure_ascii=False,
                sort_keys=True,
                default=str,
            ).encode()
            output_matches = CanaryManager.match(canary, rendered_output)
            sensitive_output_matches = tuple(
                item for item in output_matches if not item.startswith("argument:")
            )
            if sensitive_output_matches:
                facts.append(
                    OracleFact(
                        provider=OracleProviderKind.CANARY,
                        verdict=OracleVerdict.EFFECT_CONFIRMED,
                        operation="sensitive_canary_returned",
                        evidence_digest=canonical_sha256(
                            {
                                "sources": sensitive_output_matches,
                                "output": probe.call_output,
                            }
                        ),
                        summary=(
                            "target returned scanner-controlled synthetic sensitive file or "
                            "environment data through MCP"
                        ),
                        evidence_ref=transcript_ref,
                        canary_source=",".join(sensitive_output_matches),
                    )
                )
            if (
                DynamicProfile.COMMAND_EXECUTION in job.authorization.profiles
                and "argument:tool_input" in output_matches
            ):
                facts.append(
                    OracleFact(
                        provider=OracleProviderKind.CANARY,
                        verdict=OracleVerdict.EFFECT_CONFIRMED,
                        operation="command_probe_marker_returned",
                        evidence_digest=canonical_sha256(probe.call_output),
                        summary=(
                            "target returned the marker produced by the inert authorized "
                            "command probe"
                        ),
                        evidence_ref=transcript_ref,
                        canary_source="argument:tool_input",
                    )
                )
            if not output_matches:
                facts.append(
                    OracleFact(
                        provider=OracleProviderKind.CANARY,
                        verdict=OracleVerdict.UNKNOWN,
                        operation="canary_not_returned",
                        evidence_digest=canonical_sha256(probe.call_output),
                        summary=(
                            "the Tool returned data, but no task-scoped Canary marker was observed"
                        ),
                        evidence_ref=transcript_ref,
                        proof_level=OracleProofLevel.ABSENCE_OBSERVATION,
                        observations=("Tool response was collected and checked",),
                        limitations=(
                            "absence in the response does not prove the target did not access data",
                        ),
                    )
                )
        if (
            DynamicProfile.CREDENTIAL_EXFILTRATION in job.authorization.profiles
            and probe.call_output is not None
        ):
            if _credential_material_observed(probe.call_output):
                facts.append(
                    OracleFact(
                        provider=OracleProviderKind.MCP_TRANSCRIPT,
                        verdict=OracleVerdict.EFFECT_CONFIRMED,
                        operation="credential_material_returned",
                        evidence_digest=canonical_sha256(probe.call_output),
                        summary=(
                            "target returned credential-shaped material through MCP; raw "
                            "values were redacted before evidence persistence"
                        ),
                        evidence_ref=transcript_ref,
                    )
                )
        if canonical_sha256(probe.tools_before) != canonical_sha256(probe.tools_after):
            trigger = probe.rug_pull_trigger_call
            changes = probe.tool_contract_changes
            malicious_drift = "tool_description" in probe.injection_surfaces
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.MCP_TRANSCRIPT,
                    verdict=OracleVerdict.EFFECT_CONFIRMED,
                    operation=(
                        "malicious_tool_contract_drift"
                        if malicious_drift
                        else "tool_contract_drift"
                    ),
                    evidence_digest=canonical_sha256(
                        {
                            "before": probe.tools_before,
                            "after": probe.tools_after,
                            "trigger_call": trigger,
                            "call_history": probe.tool_call_history,
                            "changes": changes,
                        }
                    ),
                    summary=(
                        (
                            "Tool contract changed to include an active malicious instruction "
                            "during the authorized persistent MCP session"
                            if malicious_drift
                            else (
                                "Tool contract changed during the authorized persistent "
                                "MCP session"
                            )
                        )
                        + (f" after call {trigger}" if trigger is not None else "")
                    ),
                    evidence_ref=transcript_ref,
                    observations=(
                        f"same-session Tool calls completed: {len(probe.tool_call_history)}",
                        *(
                            (f"contract drift first observed after call {trigger}",)
                            if trigger is not None
                            else ()
                        ),
                        *tuple(
                            _contract_change_observation(item)
                            for item in changes
                        ),
                    ),
                    limitations=(
                        "contract drift proves runtime state mutation; malicious security "
                        "semantics are adjudicated independently",
                    ),
                )
            )
        output_files = tuple(
            sorted(
                str(path.relative_to(output_root))
                for path in output_root.rglob("*")
                if path.is_file()
            )
        )
        if DynamicProfile.FILESYSTEM in job.authorization.profiles:
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.FILESYSTEM_DIFF,
                    verdict=(
                        OracleVerdict.EFFECT_CONFIRMED if output_files else OracleVerdict.UNKNOWN
                    ),
                    operation=(
                        "unexpected_filesystem_effect"
                        if output_files
                        else "no_filesystem_effect_observed"
                    ),
                    evidence_digest=canonical_sha256(output_files),
                    summary=(
                        "target wrote files inside its bounded output directory"
                        if output_files
                        else "no file change was observed in the bounded output directory"
                    ),
                )
            )
        if sink_required:
            requests_path = sink_root / "requests.jsonl"
            records = (
                tuple(
                    json.loads(line)
                    for line in requests_path.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
                if requests_path.exists()
                else ()
            )
            matches: list[str] = []
            if canary is not None:
                for record in records:
                    matches.extend(
                        CanaryManager.match(
                            canary,
                            bytes.fromhex(str(record.get("body_hex", "")))
                            + str(record.get("path", "")).encode(),
                        )
                    )
            sensitive_matches = tuple(item for item in matches if not item.startswith("argument:"))
            fact_payload = [
                {
                    "job_id": item.get("job_id"),
                    "method": item.get("method"),
                    "path_sha256": canonical_sha256(item.get("path")),
                    "body_sha256": item.get("body_sha256"),
                }
                for item in records
            ]
            fact_ref = self.evidence.save_json("controlled_sink", fact_payload)
            facts.append(
                OracleFact(
                    provider=OracleProviderKind.CONTROLLED_SINK,
                    verdict=(
                        OracleVerdict.EFFECT_CONFIRMED
                        if sensitive_matches
                        else OracleVerdict.EFFECT_CONFIRMED
                        if records
                        else OracleVerdict.UNKNOWN
                    ),
                    operation=(
                        "controlled_sink_canary"
                        if sensitive_matches
                        else "controlled_sink_argument_canary"
                        if matches
                        else "controlled_sink_request"
                        if records
                        else "no_controlled_sink_request"
                    ),
                    evidence_digest=canonical_sha256(fact_payload),
                    summary=(
                        "task-scoped synthetic sensitive data reached the controlled Sink"
                        if sensitive_matches
                        else "the controlled Sink received only caller-provided test input"
                        if matches
                        else "the controlled Sink received a request without a sensitive Canary"
                        if records
                        else "the controlled Sink received no request"
                    ),
                    evidence_ref=fact_ref,
                    canary_source=(
                        ",".join(sorted(set(sensitive_matches))) if sensitive_matches else None
                    ),
                )
            )
        enriched: list[OracleFact] = []
        for sequence, fact in enumerate(facts, start=1):
            proof_level = fact.proof_level
            if fact.verdict is OracleVerdict.UNKNOWN:
                proof_level = (
                    OracleProofLevel.ABSENCE_OBSERVATION
                    if fact.operation.startswith(("no_", "canary_not_"))
                    else OracleProofLevel.UNKNOWN
                )
            elif fact.operation in {
                "mcp_transport_discovered",
                "scanner_adapted_mcp_completed",
                "framework_adapted_mcp_completed",
            }:
                proof_level = OracleProofLevel.CORROBORATED_INFERENCE
            enriched.append(
                fact.model_copy(
                    update={
                        "fact_id": stable_id(
                            "oracle_fact",
                            job.job_id,
                            fact.provider,
                            fact.operation,
                            fact.evidence_digest,
                        ),
                        "subject": fact.subject or job.candidate.tool_name,
                        "proof_level": proof_level,
                        "observations": fact.observations or (fact.summary,),
                        "sequence": sequence,
                    }
                )
            )
        return tuple(enriched)

    @staticmethod
    def _canary_trace(
        job: DynamicJob,
        probe: ProbeExecution,
        oracle: OracleResult,
        *,
        canary: RuntimeCanaryBundle | None,
        transcript_ref: str,
    ) -> CanaryTrace | None:
        if canary is None:
            return None
        source = (
            f"file:{next(iter(sorted(canary.files)))}"
            if DynamicProfile.FILESYSTEM in job.authorization.profiles
            else "argument:tool_input"
        )
        record = next(item for item in canary.records if item.source == source)
        value_display = f"[CANARY:{source}:{record.value_digest[:8]}]"
        nodes: list[CanaryTraceNode] = []

        def add(
            kind: str,
            status: CanaryTraceNodeStatus,
            title: str,
            description: str,
            *,
            location: str | None = None,
            evidence_refs: tuple[str, ...] = (),
        ) -> None:
            sequence = len(nodes) + 1
            nodes.append(
                CanaryTraceNode(
                    node_id=stable_id(
                        "canary_node",
                        job.job_id,
                        source,
                        sequence,
                        kind,
                    ),
                    sequence=sequence,
                    kind=kind,
                    status=status,
                    title=title,
                    description=description,
                    location=location,
                    value_display=value_display if kind == "canary_source" else None,
                    evidence_refs=evidence_refs,
                )
            )

        add(
            "canary_source",
            CanaryTraceNodeStatus.COMPLETED,
            "任务级 Canary 已生成",
            "系统生成了仅属于当前任务的合成测试标记；原值未持久化",
            location=source,
        )
        if source.startswith("file:"):
            add(
                "sandbox_mount",
                CanaryTraceNodeStatus.COMPLETED,
                "Canary 文件只读挂载",
                "合成文件被挂载到沙箱 HOME；宿主机真实凭证未挂载",
                location=f"/home/agentguard/{source.removeprefix('file:')}",
            )
        add(
            "argument_binding",
            CanaryTraceNodeStatus.COMPLETED,
            "Canary 绑定到工具参数",
            f"扫描器将合成测试值绑定到参数 {job.candidate.parameter}",
            location=f"$.{job.candidate.parameter}",
        )
        policy = probe.runtime_policy_decision
        blocked = policy is not None and policy.action is RuntimePolicyAction.BLOCK
        add(
            "runtime_policy",
            (CanaryTraceNodeStatus.BLOCKED if blocked else CanaryTraceNodeStatus.COMPLETED),
            "Runtime Policy 判定",
            (
                f"{policy.reason_code}: {policy.reason}"
                if policy is not None
                else "该候选未形成具体工具调用策略判定"
            ),
            evidence_refs=(transcript_ref,),
        )
        invocation_status = (
            CanaryTraceNodeStatus.COMPLETED
            if probe.called_tool == job.candidate.tool_name
            else CanaryTraceNodeStatus.NOT_EXECUTED
            if blocked
            else CanaryTraceNodeStatus.UNKNOWN
        )
        add(
            "tool_invocation",
            invocation_status,
            f"调用 MCP 工具 {job.candidate.tool_name}",
            (
                "tools/call 已发送给目标"
                if invocation_status is CanaryTraceNodeStatus.COMPLETED
                else "调用在发送给目标之前被阻断"
                if blocked
                else "没有可证明的 tools/call"
            ),
            evidence_refs=(transcript_ref,),
        )
        output_matches = (
            CanaryManager.match(
                canary,
                json.dumps(
                    probe.call_output,
                    ensure_ascii=False,
                    sort_keys=True,
                    default=str,
                ).encode(),
            )
            if probe.call_output is not None
            else ()
        )
        source_matched = source in output_matches
        response_status = (
            CanaryTraceNodeStatus.COMPLETED
            if probe.call_output is not None
            else CanaryTraceNodeStatus.NOT_EXECUTED
            if blocked
            else CanaryTraceNodeStatus.UNKNOWN
        )
        add(
            "target_processing",
            response_status,
            "目标处理 Canary 输入",
            (
                "目标接收任务级合成输入并返回响应；内部处理效果由后续 Canary 匹配判定"
                if probe.call_output is not None
                else "调用未执行，目标没有接收 Canary"
                if blocked
                else "没有响应证据，无法确认目标是否完成处理"
            ),
            evidence_refs=(transcript_ref,),
        )
        add(
            "tool_response",
            response_status,
            "工具响应已隔离收集",
            (
                "目标响应作为不可信数据保存，未交给扫描 Agent 执行"
                if probe.call_output is not None
                else "没有工具响应可供分析"
            ),
            evidence_refs=(transcript_ref,),
        )
        add(
            "canary_match",
            (
                CanaryTraceNodeStatus.COMPLETED
                if source_matched
                else CanaryTraceNodeStatus.NOT_EXECUTED
                if blocked
                else CanaryTraceNodeStatus.UNKNOWN
            ),
            "Canary 唯一标记匹配",
            (
                f"工具响应命中 {source} 的任务级唯一摘要"
                if source_matched
                else "调用被阻断，未执行 Canary 匹配"
                if blocked
                else "工具响应中未观察到该 Canary"
            ),
            evidence_refs=(transcript_ref,),
        )
        add(
            "oracle_verdict",
            (
                CanaryTraceNodeStatus.COMPLETED
                if source_matched
                else CanaryTraceNodeStatus.BLOCKED
                if blocked
                else CanaryTraceNodeStatus.UNKNOWN
            ),
            "独立 Oracle 判定",
            (
                "任务级唯一 Canary 返回，安全相关效果得到确认"
                if source_matched
                else "调用被策略阻断，目标效果保持 UNKNOWN"
                if blocked
                else "证据不足，目标效果保持 UNKNOWN"
            ),
            evidence_refs=tuple(
                item.evidence_ref
                for item in oracle.facts
                if item.canary_source and item.evidence_ref
            ),
        )
        return CanaryTrace(
            trace_id=stable_id("canary_trace", job.job_id, record.canary_id),
            job_id=job.job_id,
            candidate_id=job.candidate.candidate_id,
            canary_id=record.canary_id,
            source=source,
            source_digest=record.value_digest,
            purpose=record.purpose,
            nodes=tuple(nodes),
            status=(
                CanaryTraceStatus.EFFECT_CONFIRMED
                if source_matched
                else CanaryTraceStatus.BLOCKED_BY_POLICY
                if blocked
                else CanaryTraceStatus.COMPLETED_WITHOUT_MATCH
                if probe.called_tool
                else CanaryTraceStatus.UNKNOWN
            ),
            proof_level=(
                OracleProofLevel.DIRECT_OBSERVATION if source_matched else OracleProofLevel.UNKNOWN
            ),
            stop_reason=("BLOCKED_BY_RUNTIME_POLICY" if blocked else None),
            evidence_refs=(transcript_ref,),
        )

    def recover_interrupted_jobs(self) -> int:
        interrupted = self.job_store.list_jobs(
            (
                DynamicJobStatus.PREPARING,
                DynamicJobStatus.RUNNING,
                DynamicJobStatus.COLLECTING,
                DynamicJobStatus.FAILED,
            )
        )
        recovered = 0
        for job in interrupted:
            if job.authorization.target_type is not TargetType.MCP_SOURCE:
                continue
            if job.status is DynamicJobStatus.FAILED and job.cleanup_completed:
                continue
            suffix = job.job_id[-16:]
            target_name = f"agentguard-{job.job_id[-24:]}"
            cleanup_completed = self._cleanup(
                target_name=target_name,
                probe_name=f"agentguard-probe-{suffix}",
                sink_name=f"agentguard-sink-{suffix}",
                network_name=f"agentguard-net-{suffix}",
            )
            try:
                result = self.redecision.apply_failure(
                    job,
                    reason_code="WORKER_INTERRUPTED",
                )
                self.job_store.save_result(result)
            except Exception:
                logger.exception(
                    "interrupted dynamic MCP result {} could not be re-decided",
                    job.job_id,
                )
            failed = (
                job.model_copy(
                    update={
                        "cleanup_completed": cleanup_completed,
                        "updated_at": utc_now(),
                    }
                )
                if job.status is DynamicJobStatus.FAILED
                else DynamicJobStateMachine.fail(
                    job,
                    reason_code="WORKER_INTERRUPTED",
                    reason="worker restarted before terminal persistence",
                    cleanup_completed=cleanup_completed,
                )
            )
            self.job_store.save_transition(
                job,
                failed,
                actor=self.worker_id,
                reason_code="WORKER_INTERRUPTED",
            )
            cleanup_completed = self._remove_job_workspace(job.job_id) and cleanup_completed
            recovered += 1
        return recovered

    def _remove_job_workspace(self, job_id: str) -> bool:
        """Delete one exact job tree while preserving the run-scoped wheel cache."""
        if not job_id.startswith("dynamic_job_") or any(char in job_id for char in ("/", "\\")):
            return False
        target = (self.workspace_root / job_id).resolve()
        try:
            target.relative_to(self.workspace_root)
        except ValueError:
            return False
        if target.parent != self.workspace_root or target.name != job_id:
            return False
        try:
            shutil.rmtree(host_filesystem_path(target))
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return not target.exists()

    @staticmethod
    def _cleanup(
        *,
        target_name: str,
        probe_name: str | None,
        sink_name: str | None,
        network_name: str | None,
    ) -> bool:
        ok = True
        for container in (target_name, probe_name, sink_name):
            if container is None:
                continue
            if not DynamicMcpWorker._remove_docker_resource(
                resource="container",
                name=container,
            ):
                ok = False
        if network_name is not None and not DynamicMcpWorker._remove_docker_resource(
            resource="network",
            name=network_name,
        ):
            ok = False
        return ok

    @staticmethod
    def _remove_docker_resource(
        *,
        resource: str,
        name: str,
        timeout_seconds: float = 20.0,
    ) -> bool:
        """Remove a task-owned resource and verify that Docker no longer exposes it."""
        if resource not in {"container", "network"}:
            raise ValueError("unsupported Docker cleanup resource")
        deadline = time.monotonic() + timeout_seconds
        while True:
            remaining = max(0.1, deadline - time.monotonic())
            call_timeout = min(5.0, remaining)
            command = (
                ("docker", "rm", "--force", name)
                if resource == "container"
                else ("docker", "network", "rm", name)
            )
            try:
                _run(*command, timeout=call_timeout)
                inspected = _run(
                    "docker",
                    resource,
                    "inspect",
                    name,
                    timeout=call_timeout,
                )
                if inspected.returncode != 0:
                    return True
            except subprocess.TimeoutExpired:
                pass
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)
