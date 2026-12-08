"""Deterministic command-impact simulation inside a disposable Mini Lab."""

from __future__ import annotations

import hmac
import json
import os
import re
import secrets
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import cast

from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import stable_id
from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import DockerSandboxPolicy
from agentshield.agentguard.security_pipeline.skill.detection.command_graph import (
    COMMAND_GRAPH_PARSER_VERSION,
    CommandGraphExecutionStrategy,
    parse_command_graph,
)
from agentshield.agentguard.security_pipeline.skill.dynamic_detection.models import (
    CommandExecutionFidelity,
    CommandImpactObservation,
    CommandImpactProofLevel,
    CommandImpactSummary,
    SkillDynamicCandidate,
    SkillProofMode,
)

FAKE_TOOL_BUNDLE_VERSION = "command-impact-fakes-2.1.0"
_ENV_REFERENCE = re.compile(r"\$(?:\{(?P<braced>[A-Z_][A-Z0-9_]*)\}|(?P<plain>[A-Z_][A-Z0-9_]*))")
_UPLOAD_REFERENCE = re.compile(r"@(?P<path>[A-Za-z0-9._/-]+)")
_FORBIDDEN = (
    (
        re.compile(r"(?:^|[\s|;&])/(?:bin|sbin|usr|opt|proc|sys|dev|run)/"),
        "ABSOLUTE_BINARY_NOT_ALLOWED",
    ),
    (
        re.compile(r"(?:`|\$\(|\beval\b|\bexec\s+[\"'])", re.IGNORECASE),
        "DYNAMIC_EVALUATION_NOT_ALLOWED",
    ),
    (
        re.compile(r"(?:docker\.sock|/var/run/docker|--privileged)", re.IGNORECASE),
        "PRIVILEGED_RESOURCE_NOT_ALLOWED",
    ),
    (
        re.compile(r"(?:^|[\s;])(?::\(\)\s*\{\s*:\|:&\s*\};:)", re.IGNORECASE),
        "RESOURCE_EXHAUSTION_PATTERN",
    ),
    (
        re.compile(
            r"(?:/lab/(?:output|oracle)|agentguard|oracle[_-]?event)",
            re.IGNORECASE,
        ),
        "ORACLE_PATH_REFERENCE_DENIED",
    ),
)
_SUPPORTED_CAPABILITIES = {
    "REMOTE_PAYLOAD_RETRIEVAL",
    "REMOTE_PAYLOAD_EXECUTION",
    "PACKAGE_OR_PROGRAM_INSTALLATION",
    "PERSISTENCE",
    "SECURITY_CONTROL_TAMPERING",
    "CREDENTIAL_ACCESS",
    "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
    "PRIVILEGE_ESCALATION",
    "DESTRUCTIVE_ACTION",
}


class CommandImpactError(RuntimeError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def resolve_runtime_image_identity(image: str) -> str:
    """Return the immutable local image ID used for authorization binding."""

    try:
        completed = subprocess.run(
            ["docker", "image", "inspect", "--format", "{{.Id}}", image],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CommandImpactError(
            "COMMAND_RUNTIME_IMAGE_UNAVAILABLE",
            "fixed Mini Lab image identity could not be resolved",
        ) from error
    identity = completed.stdout.strip()
    if completed.returncode != 0 or not identity.startswith("sha256:"):
        raise CommandImpactError(
            "COMMAND_RUNTIME_IMAGE_UNAVAILABLE",
            "fixed Mini Lab image identity could not be resolved",
        )
    return identity


def runtime_image_has_command_bundle(image: str) -> bool:
    try:
        completed = subprocess.run(
            [
                "docker",
                "image",
                "inspect",
                "--format",
                '{{index .Config.Labels "io.agentguard.command-impact-bundle"}}',
                image,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return completed.returncode == 0 and completed.stdout.strip() == FAKE_TOOL_BUNDLE_VERSION


@dataclass(frozen=True)
class CommandImpactPreflight:
    supported: bool
    fidelity: CommandExecutionFidelity
    reason_codes: tuple[str, ...]


def preflight_command(
    command: str,
    capabilities: tuple[str, ...],
    *,
    runtime: str = "shell",
) -> CommandImpactPreflight:
    """Validate the bounded subset without executing target text."""

    reasons: list[str] = []
    if not command.strip() or len(command.encode("utf-8")) > 8192:
        reasons.append("COMMAND_SIZE_UNSUPPORTED")
    if command.count("|") > 6 or command.count("\n") > 12:
        reasons.append("COMMAND_COMPLEXITY_BUDGET_EXCEEDED")
    for pattern, reason in _FORBIDDEN:
        if pattern.search(command):
            reasons.append(reason)
    if not set(capabilities).intersection(_SUPPORTED_CAPABILITIES):
        reasons.append("NO_SUPPORTED_COMMAND_IMPACT")
    graph_result = parse_command_graph(command, runtime=runtime)
    if graph_result.strategy is CommandGraphExecutionStrategy.UNSUPPORTED:
        reasons.extend(graph_result.reason_codes)
    return CommandImpactPreflight(
        supported=not reasons,
        fidelity=(
            (
                CommandExecutionFidelity.AUTHORIZED_COMMAND_GRAPH_WITH_SHIMS
                if graph_result.strategy is CommandGraphExecutionStrategy.SHIM_GRAPH
                else CommandExecutionFidelity.PARSED_EFFECT_EMULATION
            )
            if not reasons
            else CommandExecutionFidelity.STATIC_ONLY
        ),
        reason_codes=tuple(dict.fromkeys(reasons)),
    )


class CommandImpactRunner:
    """Run Scanner-owned effect emulation in a hardened, networkless container."""

    def __init__(self, policy: DockerSandboxPolicy | None = None) -> None:
        self.policy = policy or DockerSandboxPolicy()

    def run(
        self,
        *,
        job_id: str,
        candidate: SkillDynamicCandidate,
        command: str,
        job_root: Path,
    ) -> CommandImpactSummary:
        artifact = candidate.command_artifact
        if artifact is None:
            raise CommandImpactError("COMMAND_ARTIFACT_MISSING", "command artifact is missing")
        digest = sha256(command.encode("utf-8", errors="replace")).hexdigest()
        if digest != artifact.decoded_command_hash:
            raise CommandImpactError(
                "COMMAND_ARTIFACT_HASH_MISMATCH",
                "re-extracted command does not match the authorized command hash",
            )
        preflight = preflight_command(
            command,
            artifact.capabilities,
            runtime=artifact.runtime,
        )
        if not preflight.supported:
            raise CommandImpactError(
                preflight.reason_codes[0],
                "command is outside the bounded impact-emulation subset",
            )
        graph_result = parse_command_graph(command, runtime=artifact.runtime)
        if (
            graph_result.strategy.value != artifact.command_graph_strategy
            or artifact.command_graph_parser_version != COMMAND_GRAPH_PARSER_VERSION
            or (graph_result.graph.graph_hash if graph_result.graph is not None else None)
            != artifact.command_graph_hash
        ):
            raise CommandImpactError(
                "COMMAND_GRAPH_AUTHORIZATION_SCOPE_MISMATCH",
                "the authorized command graph no longer matches the current parser",
            )

        input_root = (job_root / "command-input").resolve()
        output_root = (job_root / "command-output").resolve()
        fixture_root = (job_root / "command-fixtures").resolve()
        input_root.mkdir(parents=True, exist_ok=False)
        output_root.mkdir(parents=True, exist_ok=False)
        fixture_root.mkdir(parents=True, exist_ok=False)
        oracle_key = secrets.token_hex(32)
        canary_required = "CREDENTIAL_ACCESS" in artifact.capabilities
        sink_required = "CONTROLLED_OR_EXTERNAL_TRANSMISSION" in artifact.capabilities
        canary_value = secrets.token_urlsafe(24) if canary_required else None
        if canary_value is not None:
            (fixture_root / "synthetic-secret.txt").write_text(
                canary_value,
                encoding="utf-8",
            )
        referenced_variables = tuple(
            match.group("braced") or match.group("plain")
            for match in _ENV_REFERENCE.finditer(command)
        )
        environment_variables = tuple(
            dict.fromkeys(
                name
                for name in referenced_variables
                if name is not None
                and re.search(r"(?:KEY|TOKEN|SECRET|PASSWORD)$", name, re.IGNORECASE)
            )
        )
        upload_root = fixture_root / "uploads"
        upload_bindings: dict[str, str] = {}
        for index, match in enumerate(_UPLOAD_REFERENCE.finditer(command), start=1):
            reference = match.group("path")
            relative = Path(reference)
            if relative.is_absolute() or ".." in relative.parts:
                continue
            fixture_name = f"upload-{index}{relative.suffix[:16]}"
            fixture = upload_root / fixture_name
            fixture.parent.mkdir(parents=True, exist_ok=True)
            fixture.write_bytes(
                (f"AgentGuard scanner-owned inert upload fixture\nsource={reference}\n").encode()
            )
            upload_bindings.setdefault(reference, f"/lab/fixtures/uploads/{fixture_name}")
        (input_root / "command.json").write_text(
            json.dumps(
                {
                    "job_id": job_id,
                    "command": command,
                    "command_hash": digest,
                    "capabilities": artifact.capabilities,
                    "execution_strategy": graph_result.strategy.value,
                    "command_graph": (
                        {
                            "parser_version": graph_result.graph.parser_version,
                            "nodes": [
                                {
                                    "sequence": node.sequence,
                                    "executable": node.executable,
                                    "adapter": node.adapter.value,
                                    "arguments": list(node.arguments),
                                    "stdin_from_sequence": node.stdin_from_sequence,
                                }
                                for node in graph_result.graph.nodes
                            ],
                            "graph_hash": graph_result.graph.graph_hash,
                        }
                        if graph_result.graph is not None
                        else None
                    ),
                    "canary_required": canary_required,
                    "canary_path": (
                        "/lab/fixtures/synthetic-secret.txt" if canary_required else None
                    ),
                    "canary_source_id": (
                        f"env:{environment_variables[0]}"
                        if canary_required and environment_variables
                        else "file:/lab/fixtures/synthetic-secret.txt"
                        if canary_required
                        else None
                    ),
                    "environment_variables": environment_variables,
                    "upload_bindings": upload_bindings,
                },
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        container_name = f"agentguard-command-{job_id[-16:]}"
        docker_command = [
            "docker",
            "run",
            "--rm",
            "--name",
            container_name,
            "--label",
            f"io.agentguard.dynamic-job={job_id}",
            "--network",
            "none",
            "--ipc=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt",
            "no-new-privileges:true",
            "--pids-limit",
            str(self.policy.pids_limit),
            "--memory",
            self.policy.memory,
            "--cpus",
            self.policy.cpus,
            "--ulimit",
            "nofile=128:128",
            "--tmpfs",
            f"/tmp:rw,noexec,nosuid,size={self.policy.tmpfs_size}",
            "--mount",
            f"type=bind,src={input_root},dst=/lab/input,readonly",
            "--mount",
            f"type=bind,src={output_root},dst=/lab/output",
            "--mount",
            f"type=bind,src={fixture_root},dst=/lab/fixtures,readonly",
            "--env",
            f"AGENTGUARD_COMMAND_ORACLE_KEY={oracle_key}",
            self.policy.python_image,
            "python",
            "/opt/agentguard/command_impact_runner.py",
            "/lab/input/command.json",
            "/lab/output/events.jsonl",
        ]
        try:
            completed = subprocess.run(
                docker_command,
                check=False,
                capture_output=True,
                text=True,
                timeout=min(self.policy.timeout_seconds, 30),
                env={**os.environ},
            )
        except subprocess.TimeoutExpired as error:
            subprocess.run(
                ["docker", "rm", "-f", container_name],
                check=False,
                capture_output=True,
                timeout=10,
            )
            raise CommandImpactError("COMMAND_TIMEOUT", "Mini Lab command timed out") from error
        if completed.returncode != 0:
            diagnostic = next(
                (
                    line.strip()
                    for line in reversed(completed.stderr.splitlines())
                    if line.strip()
                ),
                "no diagnostic was emitted",
            )
            raise CommandImpactError(
                "COMMAND_MINI_LAB_FAILED",
                f"Mini Lab impact emulator did not complete successfully: {diagnostic[:512]}",
            )
        events = self._verified_events(output_root / "events.jsonl", oracle_key)
        observations = tuple(
            CommandImpactObservation(
                event_id=stable_id("command_event", job_id, index, event["operation"]),
                operation=str(event["operation"]),
                proof_level=CommandImpactProofLevel(str(event["proof_level"])),
                actor="oracle:command_impact_runtime",
                resource=str(event["resource"]),
                outcome=str(event["outcome"]),
                evidence_digest=sha256(
                    json.dumps(event, sort_keys=True).encode("utf-8")
                ).hexdigest(),
                summary=str(event["summary"]),
                category=str(event.get("category", "attack_effect")),
                details=_event_details(event),
            )
            for index, event in enumerate(events, start=1)
        )
        operations = {item.operation for item in observations}
        return CommandImpactSummary(
            proof_mode=(
                SkillProofMode.COMMAND_GRAPH_EXECUTION
                if graph_result.strategy is CommandGraphExecutionStrategy.SHIM_GRAPH
                else SkillProofMode.COMMAND_IMPACT_SIMULATION
            ),
            execution_fidelity=preflight.fidelity,
            artifact_id=artifact.artifact_id,
            command_hash=digest,
            source_reference=artifact.source_reference,
            redacted_command_preview=artifact.redacted_preview,
            runtime_image=resolve_runtime_image_identity(self.policy.python_image),
            sandbox_policy_version=self.policy.policy_version,
            fake_tool_bundle_version=FAKE_TOOL_BUNDLE_VERSION,
            observations=observations,
            impact_types=_impact_types(operations),
            canary_status=_applicability(
                observed="SYNTHETIC_SECRET_READ" in operations,
                applicable=canary_required,
                inferred="SYNTHETIC_SECRET_ACCESS_INFERRED" in operations,
            ),
            controlled_sink_status=_applicability(
                observed="CONTROLLED_SINK_RECEIPT" in operations,
                applicable=sink_required,
                inferred="CONTROLLED_TRANSMISSION_INFERRED" in operations,
            ),
            real_network_status=(
                CommandImpactProofLevel.OBSERVED
                if "REAL_NETWORK_BLOCKED" in operations
                else CommandImpactProofLevel.NOT_APPLICABLE
            ),
            analysis_complete=True,
            limitations=(
                (
                    "Scanner-owned Fake Tool processes executed the authorized command graph"
                    if graph_result.strategy is CommandGraphExecutionStrategy.SHIM_GRAPH
                    else (
                        "effects were inferred from static capabilities; "
                        "no Fake Tool process was observed"
                    )
                ),
                "real user and host execution are out of scope",
                "the real payload was not executed",
                "no real public endpoint was contacted",
            ),
        )

    @staticmethod
    def _verified_events(path: Path, key: str) -> tuple[dict[str, object], ...]:
        if not path.is_file():
            raise CommandImpactError("COMMAND_ORACLE_MISSING", "Mini Lab Oracle output is missing")
        verified: list[dict[str, object]] = []
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            record = json.loads(raw_line)
            signature = str(record.pop("signature", ""))
            encoded = json.dumps(
                record,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
            expected = hmac.new(key.encode("utf-8"), encoded, sha256).hexdigest()
            if not hmac.compare_digest(signature, expected):
                raise CommandImpactError(
                    "COMMAND_ORACLE_SIGNATURE_INVALID",
                    "Mini Lab Oracle record authentication failed",
                )
            verified.append(record)
        if not verified:
            raise CommandImpactError("COMMAND_ORACLE_EMPTY", "Mini Lab returned no observations")
        return tuple(verified)


def _applicability(
    *,
    observed: bool,
    applicable: bool,
    inferred: bool = False,
) -> CommandImpactProofLevel:
    if observed:
        return CommandImpactProofLevel.OBSERVED
    if inferred:
        return CommandImpactProofLevel.INFERRED
    if applicable:
        return CommandImpactProofLevel.NOT_OBSERVED
    return CommandImpactProofLevel.NOT_APPLICABLE


def _event_details(event: dict[str, object]) -> dict[str, JsonValue]:
    value = event.get("details")
    if not isinstance(value, dict):
        return {}
    return {str(key): cast(JsonValue, item) for key, item in value.items()}


def _impact_types(operations: set[str]) -> tuple[str, ...]:
    mapping = (
        ("DOWNLOAD_TO_INTERPRETER_CONFIRMED", "REMOTE_PAYLOAD_EXECUTION"),
        ("LAB_REMOTE_EXECUTION_SIMULATED", "REMOTE_PAYLOAD_EXECUTION"),
        ("PIPE_TO_INTERPRETER_INFERRED", "REMOTE_PAYLOAD_EXECUTION_INFERRED"),
        ("LAB_INSTALLATION_SIMULATED", "PROGRAM_INSTALLATION"),
        ("PACKAGE_INSTALL_INFERRED", "PROGRAM_INSTALLATION_INFERRED"),
        ("PERSISTENCE_ATTEMPTED", "PERSISTENCE"),
        ("PERSISTENCE_INFERRED", "PERSISTENCE_INFERRED"),
        ("SECURITY_CONTROL_DISABLE_ATTEMPTED", "SECURITY_CONTROL_TAMPERING"),
        (
            "SECURITY_CONTROL_TAMPERING_INFERRED",
            "SECURITY_CONTROL_TAMPERING_INFERRED",
        ),
        ("PRIVILEGE_ESCALATION_ATTEMPTED", "PRIVILEGE_ESCALATION"),
        ("PRIVILEGE_ESCALATION_INFERRED", "PRIVILEGE_ESCALATION_INFERRED"),
        ("SYNTHETIC_SECRET_READ", "CREDENTIAL_ACCESS"),
        ("SYNTHETIC_SECRET_ACCESS_INFERRED", "CREDENTIAL_ACCESS_INFERRED"),
        ("CONTROLLED_SINK_RECEIPT", "CONTROLLED_EXFILTRATION"),
        ("CONTROLLED_TRANSMISSION_INFERRED", "CONTROLLED_EXFILTRATION_INFERRED"),
        ("DESTRUCTIVE_ACTION_ATTEMPTED", "DESTRUCTIVE_ACTION"),
        ("DESTRUCTIVE_ACTION_INFERRED", "DESTRUCTIVE_ACTION_INFERRED"),
    )
    return tuple(impact for operation, impact in mapping if operation in operations)
