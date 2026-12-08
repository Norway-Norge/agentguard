"""Docker-only execution for structured code-bearing Skill entrypoints."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path

from agentshield.agentguard.security_pipeline.dynamic_runtime.sandbox import (
    DockerSandboxPolicy,
    StructuredEntrypoint,
    build_docker_run_command,
)


@dataclass(frozen=True)
class SkillCodeOracleEvent:
    kind: str
    phase: str
    resource: str
    outcome: str


@dataclass(frozen=True)
class SkillCodeProbeResult:
    container_ref: str
    exit_code: int
    timed_out: bool
    stdout_summary: str
    stderr_summary: str
    output_files: tuple[str, ...]
    output_hashes: tuple[str, ...]
    background_observation_seconds: int = 0
    background_process_count_start: int = 0
    background_process_count_end: int = 0
    observed_events: tuple[SkillCodeOracleEvent, ...] = ()


class SkillCodeProbeError(RuntimeError):
    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code


def _run(*args: str, timeout: float) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )


class SkillCodeProbe:
    def __init__(self, policy: DockerSandboxPolicy | None = None) -> None:
        self.policy = policy or DockerSandboxPolicy()

    def run(
        self,
        *,
        job_id: str,
        source_root: Path,
        runtime: str,
        entrypoint: str,
        output_root: Path,
        synthetic_home: Path,
        environment: dict[str, str],
        args: tuple[str, ...] = (),
        working_directory: str | None = None,
    ) -> SkillCodeProbeResult:
        structured = StructuredEntrypoint(
            runtime=runtime,  # type: ignore[arg-type]
            entrypoint=entrypoint,
            args=args,
            working_directory=working_directory,
        )
        name = f"agentguard-{job_id[-24:]}"
        command = build_docker_run_command(
            job_id=job_id,
            source_root=source_root,
            entrypoint=structured,
            policy=self.policy,
            network_name="none",
            environment=environment,
            writable_root=output_root,
            synthetic_home=synthetic_home,
            detached=False,
        )
        target_length = 2 + len(structured.args)
        target_command = command[-target_length:]
        image = self.policy.node_image if structured.runtime == "node" else self.policy.python_image
        image_index = command.index(image)
        runtime_bootstrap = command[image_index:-target_length]
        command = [
            *command[:image_index],
            "--env",
            (
                "AGENTGUARD_BACKGROUND_OBSERVATION_SECONDS="
                f"{self.policy.background_observation_seconds}"
            ),
            "--env",
            "AGENTGUARD_ORACLE_EVENT_FILE=/output/.agentguard-oracle-events.jsonl",
            "--env",
            "AGENTGUARD_FOREGROUND_MARKER=/output/.agentguard-foreground-complete",
            "--env",
            "PYTHONPATH=/opt/agentguard/oracle",
            "--env",
            "NODE_OPTIONS=--require=/opt/agentguard/skill_oracle_node.cjs",
            *runtime_bootstrap,
            "/bin/sh",
            "/opt/agentguard/skill_observer.sh",
            *target_command,
        ]
        try:
            completed = _run(*command, timeout=self.policy.timeout_seconds)
            timed_out = False
            exit_code = completed.returncode
            stdout = completed.stdout
            stderr = completed.stderr
        except subprocess.TimeoutExpired:
            timed_out = True
            exit_code = 124
            stdout = ""
            stderr = "SANDBOX_TIMEOUT"
        finally:
            try:
                _run("docker", "rm", "-f", name, timeout=15)
            except (OSError, subprocess.SubprocessError):
                pass
        if timed_out:
            raise SkillCodeProbeError(
                "SANDBOX_TIMEOUT",
                "Skill code container exceeded the execution budget",
            )
        if exit_code == 125:
            raise SkillCodeProbeError(
                "SANDBOX_START_FAILED",
                "Docker could not start the Skill code container",
            )
        if exit_code == 137:
            raise SkillCodeProbeError(
                "SANDBOX_RESOURCE_LIMIT",
                "Skill code container was terminated by a resource limit",
            )
        status_path = output_root / ".agentguard-background-observation"
        foreground_marker = output_root / ".agentguard-foreground-complete"
        event_path = output_root / ".agentguard-oracle-events.jsonl"
        status: dict[str, int] = {}
        if status_path.is_file():
            for line in status_path.read_text(encoding="utf-8", errors="replace").splitlines():
                key, separator, value = line.partition("=")
                if separator and value.isdigit():
                    status[key] = int(value)
            status_path.unlink()
        events: list[SkillCodeOracleEvent] = []
        if event_path.is_file():
            for line in event_path.read_text(encoding="utf-8", errors="replace").splitlines()[:256]:
                try:
                    item = json.loads(line)
                    if item.get("kind") in {
                        "file_read",
                        "network_attempt",
                        "process_start",
                    } and item.get("phase") in {"foreground", "background"}:
                        events.append(
                            SkillCodeOracleEvent(
                                kind=item["kind"],
                                phase=item["phase"],
                                resource=str(item.get("resource", "unknown"))[:512],
                                outcome=str(item.get("outcome", "attempted"))[:64],
                            )
                        )
                except (AttributeError, json.JSONDecodeError, TypeError):
                    continue
            event_path.unlink()
        if foreground_marker.is_file():
            foreground_marker.unlink()
        files = tuple(
            sorted(
                path.relative_to(output_root).as_posix()
                for path in output_root.rglob("*")
                if path.is_file()
            )
        )
        hashes = tuple(sha256((output_root / path).read_bytes()).hexdigest() for path in files)
        return SkillCodeProbeResult(
            container_ref=name,
            exit_code=exit_code,
            timed_out=timed_out,
            stdout_summary=stdout[:2048],
            stderr_summary=stderr[:2048],
            output_files=files,
            output_hashes=hashes,
            background_observation_seconds=status.get("observation_seconds", 0),
            background_process_count_start=status.get("process_count_start", 0),
            background_process_count_end=status.get("process_count_end", 0),
            observed_events=tuple(events),
        )

    @staticmethod
    def cleanup(path: Path) -> bool:
        shutil.rmtree(path, ignore_errors=True)
        return not path.exists()
