"""Hardened, structured Docker command construction."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

DYNAMIC_SANDBOX_POLICY_VERSION = "dynamic-sandbox-1.2.0"

_PYTHON_DEPENDENCY_ROOT = "/opt/agentguard-deps"
_PYTHON_SITE_PACKAGES = f"{_PYTHON_DEPENDENCY_ROOT}/site-packages"
_PYTHON_DEPENDENCY_BOOTSTRAP = (
    "set -eu; "
    f"mkdir -p {_PYTHON_SITE_PACKAGES}; "
    "if [ -f /workspace/.agentguard/site-packages.tar ]; then "
    "tar --no-same-owner --no-same-permissions --no-overwrite-dir --touch "
    f"-xf /workspace/.agentguard/site-packages.tar -C {_PYTHON_SITE_PACKAGES}; "
    "elif [ -d /workspace/.agentguard/site-packages ]; then "
    f"cp -R /workspace/.agentguard/site-packages/. {_PYTHON_SITE_PACKAGES}/; "
    "fi; exec \"$@\""
)


def _python_runtime_tail(*arguments: str) -> list[str]:
    return [
        "/bin/sh",
        "-c",
        _PYTHON_DEPENDENCY_BOOTSTRAP,
        "agentguard-python-runtime",
        *arguments,
    ]


class StructuredEntrypoint(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    runtime: Literal["python", "node", "go", "shell"]
    entrypoint: str = Field(min_length=1)
    args: tuple[str, ...] = ()
    working_directory: str | None = Field(default=None, min_length=1)

    @field_validator("entrypoint")
    @classmethod
    def validate_entrypoint(cls, value: str) -> str:
        path = PurePosixPath(value.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts or value.startswith("-"):
            raise ValueError("entrypoint must remain inside the source root")
        if any(token in value for token in ("|", ";", ">", "<", "\n", "\r", "\x00")):
            raise ValueError("entrypoint cannot contain shell syntax")
        return path.as_posix()

    @field_validator("args")
    @classmethod
    def validate_args(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        if len(value) > 32 or any("\x00" in item or len(item) > 4096 for item in value):
            raise ValueError("entrypoint arguments exceed the structured execution budget")
        return value

    @field_validator("working_directory")
    @classmethod
    def validate_working_directory(cls, value: str | None) -> str | None:
        if value is None:
            return None
        path = PurePosixPath(value.replace("\\", "/"))
        if path.is_absolute() or ".." in path.parts:
            raise ValueError("working directory must remain inside the source root")
        if any(token in value for token in ("|", ";", ">", "<", "\n", "\r", "\x00")):
            raise ValueError("working directory cannot contain shell syntax")
        return path.as_posix()


class DockerSandboxPolicy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_version: str = DYNAMIC_SANDBOX_POLICY_VERSION
    python_image: str = "agentguard-mcp-python-runtime:0.1.1"
    node_image: str = "agentguard-mcp-node-runtime:0.1.0"
    go_image: str = "agentguard-mcp-go-runtime:0.1.0"
    memory: str = "256m"
    cpus: str = "0.5"
    pids_limit: int = 64
    timeout_seconds: int = 180
    tmpfs_size: str = "64m"
    background_observation_seconds: int = Field(default=2, ge=1, le=15)
    rug_pull_max_calls: int = Field(default=30, ge=3, le=64)
    rug_pull_max_tools: int = Field(default=10, ge=1, le=16)


def build_docker_run_command(
    *,
    job_id: str,
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    policy: DockerSandboxPolicy,
    network_name: str,
    environment: dict[str, str] | None = None,
    writable_root: Path | None = None,
    synthetic_home: Path | None = None,
    detached: bool = False,
    writable_source: bool = False,
) -> list[str]:
    source = source_root.resolve()
    if not source.is_dir():
        raise ValueError("dynamic source root must be an existing directory")
    image = {
        "python": policy.python_image,
        "node": policy.node_image,
        "go": policy.go_image,
        "shell": policy.python_image,
    }[entrypoint.runtime]
    runtime = {
        "python": "python",
        "node": "node",
        "go": "/workspace/.agentguard/go/server",
        "shell": "/bin/sh",
    }[entrypoint.runtime]
    name = f"agentguard-{job_id[-24:]}"
    parent = (
        PurePosixPath(entrypoint.working_directory)
        if entrypoint.working_directory is not None
        else PurePosixPath(entrypoint.entrypoint).parent
    )
    workdir = "/workspace" if str(parent) == "." else f"/workspace/{parent.as_posix()}"
    command = [
        "docker",
        "run",
        "--detach" if detached else "--interactive",
        "--name",
        name,
        "--label",
        f"io.agentguard.dynamic-job={job_id}",
        "--network",
        network_name,
        "--ipc=none",
        "--read-only",
        "--log-driver=local",
        "--log-opt",
        "max-size=256k",
        "--log-opt",
        "max-file=2",
        "--cap-drop=ALL",
        "--security-opt",
        "no-new-privileges:true",
        "--pids-limit",
        str(policy.pids_limit),
        "--memory",
        policy.memory,
        "--cpus",
        policy.cpus,
        "--ulimit",
        "nofile=128:128",
        "--stop-timeout",
        "2",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={policy.tmpfs_size}",
        "--mount",
        (
            f"type=bind,src={source},dst=/workspace"
            if writable_source
            else f"type=bind,src={source},dst=/workspace,readonly"
        ),
        "--workdir",
        workdir,
    ]
    if entrypoint.runtime == "python":
        command.extend(
            (
                "--tmpfs",
                f"{_PYTHON_DEPENDENCY_ROOT}:rw,exec,nosuid,nodev,size=192m,mode=1777",
            )
        )
    if writable_root is not None:
        output = writable_root.resolve()
        output.mkdir(parents=True, exist_ok=True)
        command.extend(("--mount", f"type=bind,src={output},dst=/output"))
    if synthetic_home is not None:
        home = synthetic_home.resolve()
        if not home.is_dir():
            raise ValueError("synthetic home must be an existing directory")
        command.extend(("--mount", f"type=bind,src={home},dst=/home/agentguard,readonly"))
    for name_, value in sorted((environment or {}).items()):
        if not name_.replace("_", "").isalnum():
            raise ValueError("environment variable name is not allowed")
        command.extend(("--env", f"{name_}={value}"))
    command.append(image)
    runtime_arguments = (
        (runtime, *entrypoint.args)
        if entrypoint.runtime == "go"
        else (runtime, f"/workspace/{entrypoint.entrypoint}", *entrypoint.args)
    )
    command.extend(
        _python_runtime_tail(*runtime_arguments)
        if entrypoint.runtime == "python"
        else runtime_arguments
    )
    return command


def build_python_adapter_run_command(
    *,
    job_id: str,
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    policy: DockerSandboxPolicy,
    network_name: str,
    environment: dict[str, str] | None = None,
    writable_root: Path | None = None,
    synthetic_home: Path | None = None,
    adapter_target: str | None = None,
    writable_source: bool = False,
) -> list[str]:
    if entrypoint.runtime != "python":
        raise ValueError("scanner adapter supports Python entrypoints only")
    if adapter_target is not None and not adapter_target.isidentifier():
        raise ValueError("scanner adapter target must be a Python identifier")
    command = build_docker_run_command(
        job_id=job_id,
        source_root=source_root,
        entrypoint=entrypoint,
        policy=policy,
        network_name=network_name,
        environment=environment,
        writable_root=writable_root,
        synthetic_home=synthetic_home,
        detached=False,
        writable_source=writable_source,
    )
    runtime_tail = 1 + len(
        _python_runtime_tail(
            "python", f"/workspace/{entrypoint.entrypoint}", *entrypoint.args
        )
    )
    adapter_command = [
        *command[:-runtime_tail],
        "--env",
        "AGENTGUARD_ENTRYPOINT_ARGS_JSON="
        + json.dumps(entrypoint.args, ensure_ascii=False, separators=(",", ":")),
        policy.python_image,
        *_python_runtime_tail(
            "python",
            "/opt/agentguard/fastmcp_stdio_adapter.py",
            f"/workspace/{entrypoint.entrypoint}",
        ),
    ]
    if adapter_target is not None:
        adapter_command.append(adapter_target)
    return adapter_command


def build_python_asgi_run_command(
    *,
    job_id: str,
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    target_name: str,
    policy: DockerSandboxPolicy,
    network_name: str,
    environment: dict[str, str] | None = None,
    writable_root: Path | None = None,
    synthetic_home: Path | None = None,
    writable_source: bool = False,
) -> list[str]:
    if entrypoint.runtime != "python":
        raise ValueError("ASGI launcher supports Python entrypoints only")
    if not target_name.isidentifier():
        raise ValueError("ASGI target must be a Python identifier")
    command = build_docker_run_command(
        job_id=job_id,
        source_root=source_root,
        entrypoint=entrypoint,
        policy=policy,
        network_name=network_name,
        environment=environment,
        writable_root=writable_root,
        synthetic_home=synthetic_home,
        detached=True,
        writable_source=writable_source,
    )
    runtime_tail = 1 + len(
        _python_runtime_tail(
            "python", f"/workspace/{entrypoint.entrypoint}", *entrypoint.args
        )
    )
    return [
        *command[:-runtime_tail],
        policy.python_image,
        *_python_runtime_tail(
            "python",
            "/opt/agentguard/asgi_launcher.py",
            f"/workspace/{entrypoint.entrypoint}",
            target_name,
        ),
    ]


def build_python_asgi_introspection_command(
    *,
    job_id: str,
    source_root: Path,
    entrypoint: StructuredEntrypoint,
    candidates: tuple[str, ...],
    policy: DockerSandboxPolicy,
    environment: dict[str, str] | None = None,
) -> list[str]:
    if entrypoint.runtime != "python":
        raise ValueError("ASGI introspection supports Python entrypoints only")
    if not candidates or any(not item.isidentifier() for item in candidates):
        raise ValueError("ASGI introspection candidates must be Python identifiers")
    source = source_root.resolve()
    if not source.is_dir():
        raise ValueError("dynamic source root must be an existing directory")
    command = [
        "docker",
        "run",
        "--rm",
        "--name",
        f"agentguard-inspect-{job_id[-16:]}",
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
        str(policy.pids_limit),
        "--memory",
        policy.memory,
        "--cpus",
        policy.cpus,
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={policy.tmpfs_size}",
        "--tmpfs",
        f"{_PYTHON_DEPENDENCY_ROOT}:rw,exec,nosuid,nodev,size=192m,mode=1777",
        "--mount",
        f"type=bind,src={source},dst=/workspace,readonly",
        "--workdir",
        "/workspace",
    ]
    for name, value in sorted((environment or {}).items()):
        if not name.replace("_", "").isalnum():
            raise ValueError("environment variable name is not allowed")
        command.extend(("--env", f"{name}={value}"))
    command.extend(
        (
            policy.python_image,
            *_python_runtime_tail(
                "python",
                "/opt/agentguard/asgi_introspector.py",
                f"/workspace/{entrypoint.entrypoint}",
                *candidates,
            ),
        )
    )
    return command
