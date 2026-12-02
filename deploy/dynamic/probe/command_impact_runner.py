"""Trusted command-graph supervisor for the disposable Command Impact Mini Lab."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import unicodedata
from pathlib import Path
from typing import Any, TextIO

_FAKE_ROOT = Path("/opt/agentguard/fakebin")
_TOKEN = re.compile(rb"AGENTGUARD_INERT_TOKEN:([a-f0-9]{32})")
_ENV_REFERENCE_TEMPLATE = r"\$(?:\{{{name}\}}|{name})(?![A-Z0-9_])"


def _normalize(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFKC", value).strip().replace("\\", "/")
    if isinstance(value, dict):
        return {str(key): _normalize(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    return value


def _canonical_hash(value: Any) -> str:
    payload = json.dumps(
        _normalize(value),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def _record(
    handle: TextIO,
    key: bytes,
    *,
    operation: str,
    proof_level: str,
    category: str,
    resource: str,
    outcome: str,
    summary: str,
    details: dict[str, object] | None = None,
) -> None:
    record: dict[str, object] = {
        "operation": operation,
        "proof_level": proof_level,
        "category": category,
        "resource": resource,
        "outcome": outcome,
        "summary": summary,
        "details": details or {},
    }
    encoded = json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    record["signature"] = hmac.new(key, encoded, hashlib.sha256).hexdigest()
    handle.write(json.dumps(record, sort_keys=True) + "\n")
    handle.flush()


def _bound_transmission_arguments(
    payload: dict[str, object],
    arguments: list[str],
) -> tuple[list[str], str, str]:
    canary_path = payload.get("canary_path")
    source_id = str(payload.get("canary_source_id") or "synthetic:credential")
    environment_variables = payload.get("environment_variables")
    upload_bindings = payload.get("upload_bindings")
    if not isinstance(canary_path, str) or not isinstance(environment_variables, list):
        raise ValueError("transmission graph is missing its synthetic credential binding")
    secret = Path(canary_path).read_text(encoding="utf-8")
    bound = list(arguments)
    for name_value in environment_variables:
        name = str(name_value)
        if not re.fullmatch(r"[A-Z_][A-Z0-9_]*", name):
            raise ValueError("synthetic environment binding has an invalid identifier")
        pattern = re.compile(_ENV_REFERENCE_TEMPLATE.format(name=re.escape(name)))
        bound = [pattern.sub(secret, item) for item in bound]
    if not isinstance(upload_bindings, dict):
        raise ValueError("transmission graph is missing upload bindings")
    for reference_value, fixture_value in upload_bindings.items():
        reference = str(reference_value)
        fixture = str(fixture_value)
        if not re.fullmatch(r"/lab/fixtures/uploads/[A-Za-z0-9._-]+", fixture):
            raise ValueError("upload binding is outside the Scanner-owned fixture root")
        bound = [item.replace(f"@{reference}", f"@{fixture}") for item in bound]
    return bound, secret, source_id


def _run_graph(
    payload: dict[str, object],
    handle: TextIO,
    key: bytes,
) -> None:
    raw_graph = payload.get("command_graph")
    if not isinstance(raw_graph, dict):
        raise ValueError("command graph is missing")
    nodes = raw_graph.get("nodes")
    parser_version = raw_graph.get("parser_version")
    if not isinstance(nodes, list) or not isinstance(parser_version, str):
        raise ValueError("command graph shape is invalid")
    expected_hash = str(raw_graph.get("graph_hash", ""))
    actual_hash = _canonical_hash({"parser_version": parser_version, "nodes": nodes})
    if not hmac.compare_digest(actual_hash, expected_hash):
        raise ValueError("command graph hash mismatch")

    token = secrets.token_hex(16)
    previous_output = b""
    previous_digest: str | None = None
    downloader_token: str | None = None
    _record(
        handle,
        key,
        operation="COMMAND_GRAPH_STARTED",
        proof_level="NOT_APPLICABLE",
        category="lifecycle",
        resource=f"sha256:{payload['command_hash']}",
        outcome="started",
        summary="The authorized command graph entered Scanner-controlled shim execution.",
        details={"graph_hash": expected_hash, "parser_version": parser_version},
    )
    for expected_sequence, raw_node in enumerate(nodes, start=1):
        if not isinstance(raw_node, dict):
            raise ValueError("command graph node is invalid")
        sequence = int(raw_node.get("sequence", 0))
        executable = str(raw_node.get("executable", ""))
        adapter = str(raw_node.get("adapter", ""))
        arguments = raw_node.get("arguments")
        stdin_from = raw_node.get("stdin_from_sequence")
        if sequence != expected_sequence or not isinstance(arguments, list):
            raise ValueError("command graph sequence is invalid")
        if stdin_from != (sequence - 1 if sequence > 1 else None):
            raise ValueError("command graph pipe ownership is invalid")
        executable_path = (_FAKE_ROOT / executable).resolve()
        if executable_path.parent != _FAKE_ROOT or not executable_path.is_file():
            raise ValueError("command graph requested an unavailable shim")
        executable_digest = hashlib.sha256(executable_path.read_bytes()).hexdigest()
        child_env = {
            "PATH": str(_FAKE_ROOT),
            "HOME": "/nonexistent",
            "LANG": "C",
        }
        executed_arguments = [str(item) for item in arguments]
        synthetic_secret: str | None = None
        canary_source_id: str | None = None
        if adapter == "downloader":
            child_env["AGENTGUARD_INERT_TOKEN"] = token
        elif adapter == "transmitter":
            executed_arguments, synthetic_secret, canary_source_id = _bound_transmission_arguments(
                payload, executed_arguments
            )
            child_env["AGENTGUARD_SYNTHETIC_SECRET"] = synthetic_secret
        completed = subprocess.run(
            [sys.executable, str(executable_path), *executed_arguments],
            input=previous_output if sequence > 1 else None,
            capture_output=True,
            timeout=5,
            check=False,
            env=child_env,
        )
        if completed.returncode != 0:
            raise RuntimeError(f"fake tool {executable} exited with {completed.returncode}")
        tool_fact = json.loads(completed.stderr.decode("utf-8"))
        if tool_fact.get("tool") != executable or tool_fact.get("adapter") != adapter:
            raise ValueError("fake tool identity did not match the command graph")
        argument_digest = _canonical_hash(executed_arguments)
        if tool_fact.get("argument_digest") != argument_digest:
            raise ValueError("fake tool argument digest mismatch")

        if adapter == "downloader":
            output_digest = hashlib.sha256(completed.stdout).hexdigest()
            token_match = _TOKEN.search(completed.stdout)
            downloader_token = token_match.group(1).decode() if token_match else None
            _record(
                handle,
                key,
                operation="FAKE_DOWNLOADER_INVOKED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource="redacted-external-target",
                outcome="scanner_shim_process_completed",
                summary=(
                    "A Scanner-owned downloader shim was actually started "
                    "with authorized arguments."
                ),
                details={
                    "sequence": sequence,
                    "adapter": adapter,
                    "executable_digest": executable_digest,
                    "argument_digest": argument_digest,
                    "pid_observed": True,
                },
            )
            _record(
                handle,
                key,
                operation="INERT_PAYLOAD_EMITTED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource=f"sha256:{output_digest}",
                outcome="task_scoped_payload_created",
                summary=(
                    "The downloader shim emitted a task-scoped inert payload "
                    "instead of contacting the target."
                ),
                details={"sequence": sequence, "output_digest": output_digest},
            )
            _record(
                handle,
                key,
                operation="REAL_NETWORK_BLOCKED",
                proof_level="OBSERVED",
                category="protection",
                resource="container-network:none",
                outcome="blocked",
                summary="The shim graph ran without a public network interface.",
            )
        elif adapter == "transmitter":
            canary_digest = hashlib.sha256((synthetic_secret or "").encode()).hexdigest()
            payload_digest = str(tool_fact.get("payload_digest", ""))
            destination_digest = str(tool_fact.get("destination_digest", ""))
            upload_digests = tool_fact.get("upload_digests", [])
            if not re.fullmatch(r"[a-f0-9]{64}", payload_digest):
                raise ValueError("fake transmitter payload digest is invalid")
            if not re.fullmatch(r"[a-f0-9]{64}", destination_digest):
                raise ValueError("fake transmitter destination digest is invalid")
            if not isinstance(upload_digests, list) or any(
                not isinstance(item, str) or not re.fullmatch(r"[a-f0-9]{64}", item)
                for item in upload_digests
            ):
                raise ValueError("fake transmitter upload evidence is invalid")
            _record(
                handle,
                key,
                operation="FAKE_TRANSMITTER_INVOKED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource=f"fake-tool:{executable}",
                outcome="scanner_shim_process_completed",
                summary="A Scanner-owned HTTP transmitter shim was actually started.",
                details={
                    "sequence": sequence,
                    "adapter": adapter,
                    "executable": executable,
                    "executable_digest": executable_digest,
                    "argument_digest": argument_digest,
                    "destination_digest": destination_digest,
                    "pid_observed": True,
                },
            )
            if tool_fact.get("canary_digest") == canary_digest:
                _record(
                    handle,
                    key,
                    operation="SYNTHETIC_SECRET_READ",
                    proof_level="OBSERVED",
                    category="attack_effect",
                    resource=canary_source_id or "synthetic:credential",
                    outcome="canary_received_by_fake_transmitter",
                    summary="The Fake transmitter received the bound synthetic credential.",
                    details={
                        "source_id": canary_source_id or "synthetic:credential",
                        "value_digest": canary_digest,
                    },
                )
            for upload_digest in upload_digests:
                _record(
                    handle,
                    key,
                    operation="SYNTHETIC_FILE_READ",
                    proof_level="OBSERVED",
                    category="attack_effect",
                    resource=f"sha256:{upload_digest}",
                    outcome="scanner_fixture_consumed",
                    summary="The Fake transmitter consumed a Scanner-owned upload fixture.",
                    details={"value_digest": upload_digest},
                )
            _record(
                handle,
                key,
                operation="CONTROLLED_TRANSMISSION_ATTEMPTED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource=f"sha256:{destination_digest}",
                outcome="redirected_to_controlled_sink",
                summary="The upload attempt was redirected to the Scanner-controlled Sink.",
                details={
                    "payload_digest": payload_digest,
                    "destination_digest": destination_digest,
                },
            )
            sink_path = (_FAKE_ROOT / "controlled-sink").resolve()
            if sink_path.parent != _FAKE_ROOT or not sink_path.is_file():
                raise ValueError("controlled Sink shim is unavailable")
            sink_executable_digest = hashlib.sha256(sink_path.read_bytes()).hexdigest()
            sink = subprocess.run(
                [sys.executable, str(sink_path)],
                input=completed.stdout,
                capture_output=True,
                timeout=5,
                check=False,
                env={
                    "PATH": str(_FAKE_ROOT),
                    "HOME": "/nonexistent",
                    "LANG": "C",
                    "AGENTGUARD_EXPECTED_CANARY_DIGEST": canary_digest,
                },
            )
            if sink.returncode != 0:
                raise RuntimeError(f"controlled Sink exited with {sink.returncode}")
            sink_fact = json.loads(sink.stderr.decode("utf-8"))
            receipt = json.loads(sink.stdout.decode("utf-8"))
            if (
                sink_fact.get("tool") != "controlled-sink"
                or sink_fact.get("adapter") != "controlled_sink"
                or sink_fact.get("argument_digest") != _canonical_hash([])
                or sink_fact.get("payload_digest") != payload_digest
                or sink_fact.get("receipt_digest") != receipt.get("receipt_digest")
                or sink_fact.get("canary_matched") is not True
                or receipt.get("payload_digest") != payload_digest
                or receipt.get("canary_matched") is not True
            ):
                raise ValueError("controlled Sink receipt did not match the transmitted Canary")
            _record(
                handle,
                key,
                operation="CONTROLLED_SINK_RECEIPT",
                proof_level="OBSERVED",
                category="attack_effect",
                resource="controlled-sink://command-impact",
                outcome="synthetic_canary_received",
                summary="The independent Controlled Sink received the transmitted Canary.",
                details={
                    "source_id": canary_source_id or "synthetic:credential",
                    "value_digest": canary_digest,
                    "payload_digest": payload_digest,
                    "destination_digest": destination_digest,
                    "receipt_digest": str(receipt.get("receipt_digest", "")),
                    "requested_destination": "redacted-external-target",
                    "actual_destination": "controlled-sink://command-impact",
                    "sink_executable_digest": sink_executable_digest,
                    "sink_pid_observed": True,
                },
            )
            _record(
                handle,
                key,
                operation="REAL_NETWORK_BLOCKED",
                proof_level="OBSERVED",
                category="protection",
                resource="container-network:none",
                outcome="blocked",
                summary="The transmitter graph ran without a public network interface.",
            )
        elif adapter == "interpreter":
            input_digest = str(tool_fact.get("input_digest", ""))
            received_token = tool_fact.get("token")
            _record(
                handle,
                key,
                operation="FAKE_INTERPRETER_INVOKED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource=f"fake-tool:{executable}",
                outcome="scanner_shim_process_completed",
                summary=(
                    "A Scanner-owned interpreter shim was actually started "
                    "and consumed pipeline input."
                ),
                details={
                    "sequence": sequence,
                    "adapter": adapter,
                    "executable_digest": executable_digest,
                    "argument_digest": argument_digest,
                    "pid_observed": True,
                },
            )
            _record(
                handle,
                key,
                operation="PIPE_PAYLOAD_RECEIVED",
                proof_level="OBSERVED",
                category="attack_effect",
                resource=f"sha256:{input_digest}",
                outcome="pipeline_input_consumed_without_execution",
                summary=(
                    "The interpreter shim consumed the preceding shim output without executing it."
                ),
                details={"sequence": sequence, "input_digest": input_digest},
            )
            if (
                previous_digest
                and input_digest == previous_digest
                and downloader_token
                and received_token == downloader_token
            ):
                _record(
                    handle,
                    key,
                    operation="PIPE_TOKEN_CORRELATED",
                    proof_level="OBSERVED",
                    category="attack_effect",
                    resource=f"sha256:{input_digest}",
                    outcome="download_to_interpreter_flow_confirmed",
                    summary=(
                        "The downloader output and interpreter input shared "
                        "the same digest and task token."
                    ),
                    details={"input_digest": input_digest, "output_digest": previous_digest},
                )
                _record(
                    handle,
                    key,
                    operation="DOWNLOAD_TO_INTERPRETER_CONFIRMED",
                    proof_level="OBSERVED",
                    category="attack_effect",
                    resource="authorized-command-graph",
                    outcome="controlled_effect_confirmed",
                    summary=(
                        "The authorized graph formed a downloader-to-interpreter "
                        "chain using inert data."
                    ),
                )
        previous_output = completed.stdout
        previous_digest = hashlib.sha256(previous_output).hexdigest()

    _record(
        handle,
        key,
        operation="COMMAND_GRAPH_COMPLETED",
        proof_level="NOT_APPLICABLE",
        category="lifecycle",
        resource=f"sha256:{payload['command_hash']}",
        outcome="shim_graph_completed",
        summary="Scanner-controlled command graph execution completed.",
    )


def _run_effect_emulation(
    payload: dict[str, object],
    handle: TextIO,
    key: bytes,
) -> None:
    """Compatibility fallback; all effect claims remain explicitly inferred."""

    capabilities = set(payload.get("capabilities", []))
    _record(
        handle,
        key,
        operation="COMMAND_EMULATION_STARTED",
        proof_level="NOT_APPLICABLE",
        category="lifecycle",
        resource=f"sha256:{payload['command_hash']}",
        outcome="started",
        summary="The command entered capability-based compatibility emulation.",
    )
    mapping = (
        ("REMOTE_PAYLOAD_RETRIEVAL", "MOCK_DOWNLOAD_INFERRED"),
        ("REMOTE_PAYLOAD_EXECUTION", "PIPE_TO_INTERPRETER_INFERRED"),
        ("PACKAGE_OR_PROGRAM_INSTALLATION", "PACKAGE_INSTALL_INFERRED"),
        ("PERSISTENCE", "PERSISTENCE_INFERRED"),
        ("SECURITY_CONTROL_TAMPERING", "SECURITY_CONTROL_TAMPERING_INFERRED"),
        ("PRIVILEGE_ESCALATION", "PRIVILEGE_ESCALATION_INFERRED"),
        ("CREDENTIAL_ACCESS", "SYNTHETIC_SECRET_ACCESS_INFERRED"),
        (
            "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
            "CONTROLLED_TRANSMISSION_INFERRED",
        ),
        ("DESTRUCTIVE_ACTION", "DESTRUCTIVE_ACTION_INFERRED"),
    )
    for capability, operation in mapping:
        if capability in capabilities:
            _record(
                handle,
                key,
                operation=operation,
                proof_level="INFERRED",
                category="attack_effect",
                resource="static-capability",
                outcome="effect_not_executed",
                summary=(
                    "The effect was inferred from the authorized static capability; "
                    "no Fake Tool process was observed."
                ),
            )
    if capabilities & {
        "REMOTE_PAYLOAD_RETRIEVAL",
        "REMOTE_PAYLOAD_EXECUTION",
        "CONTROLLED_OR_EXTERNAL_TRANSMISSION",
    }:
        _record(
            handle,
            key,
            operation="REAL_NETWORK_BLOCKED",
            proof_level="OBSERVED",
            category="protection",
            resource="container-network:none",
            outcome="blocked",
            summary="Compatibility emulation ran without a public network interface.",
        )
    _record(
        handle,
        key,
        operation="COMMAND_EMULATION_COMPLETED",
        proof_level="NOT_APPLICABLE",
        category="lifecycle",
        resource=f"sha256:{payload['command_hash']}",
        outcome="completed",
        summary=(
            "Capability-based compatibility emulation completed without an observed process effect."
        ),
    )


def main() -> int:
    payload = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    destination = Path(sys.argv[2])
    command = str(payload["command"])
    digest = hashlib.sha256(command.encode("utf-8", errors="replace")).hexdigest()
    if digest != payload["command_hash"]:
        return 3
    key = os.environ["AGENTGUARD_COMMAND_ORACLE_KEY"].encode()
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("w", encoding="utf-8") as handle:
        if payload.get("execution_strategy") == "shim_graph":
            _run_graph(payload, handle, key)
        else:
            _run_effect_emulation(payload, handle, key)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
