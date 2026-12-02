"""Safe persistence for the AgentGuard model settings exposed by Control."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path

from dotenv import dotenv_values, find_dotenv

_MODEL_KEYS = (
    "AGENTGUARD_LLM_REVIEW_MODEL",
    "AGENTGUARD_LLM_ADVICE_MODEL",
    "AGENTGUARD_LLM_API_KEY",
    "AGENTGUARD_LLM_BASE_URL",
    "AGENTGUARD_SKILL_AGENT_MODEL",
    "AGENTGUARD_SKILL_AGENT_API_KEY",
    "AGENTGUARD_SKILL_AGENT_BASE_URL",
)
_ASSIGNMENT = re.compile(r"^(?P<prefix>\s*)(?P<key>[A-Za-z_][A-Za-z0-9_]*)\s*=.*$")


@dataclass(frozen=True, slots=True)
class ModelConfigSnapshot:
    model: str
    base_url: str
    api_key_configured: bool


def resolve_env_path(path: str | Path | None = None) -> Path:
    """Resolve the same project .env location used by the existing settings loader."""

    if path is not None:
        return Path(path).expanduser().resolve()
    discovered = find_dotenv(usecwd=True)
    return Path(discovered or ".env").expanduser().resolve()


def read_model_config(path: str | Path | None = None) -> ModelConfigSnapshot:
    env_path = resolve_env_path(path)
    values = {
        key: value
        for key, value in dotenv_values(env_path).items()
        if isinstance(value, str)
    }

    def value(name: str) -> str:
        return (values.get(name) or os.environ.get(name) or "").strip()

    return ModelConfigSnapshot(
        model=value("AGENTGUARD_LLM_REVIEW_MODEL")
        or value("AGENTGUARD_SKILL_AGENT_MODEL"),
        base_url=value("AGENTGUARD_LLM_BASE_URL")
        or value("AGENTGUARD_SKILL_AGENT_BASE_URL"),
        api_key_configured=bool(
            value("AGENTGUARD_LLM_API_KEY")
            or value("AGENTGUARD_SKILL_AGENT_API_KEY")
        ),
    )


def write_model_config(
    *,
    model: str,
    base_url: str,
    api_key: str,
    path: str | Path | None = None,
) -> ModelConfigSnapshot:
    """Persist one shared model profile for MCP review and Skill Agent execution."""

    env_path = resolve_env_path(path)
    env_path.parent.mkdir(parents=True, exist_ok=True)
    current_values = {
        key: value
        for key, value in dotenv_values(env_path).items()
        if isinstance(value, str)
    }
    if not api_key.strip():
        api_key = (
            current_values.get("AGENTGUARD_LLM_API_KEY")
            or current_values.get("AGENTGUARD_SKILL_AGENT_API_KEY")
            or os.environ.get("AGENTGUARD_LLM_API_KEY", "")
            or os.environ.get("AGENTGUARD_SKILL_AGENT_API_KEY", "")
        )

    updates = {
        "AGENTGUARD_LLM_REVIEW_MODEL": model.strip(),
        "AGENTGUARD_LLM_ADVICE_MODEL": model.strip(),
        "AGENTGUARD_LLM_API_KEY": api_key.strip(),
        "AGENTGUARD_LLM_BASE_URL": base_url.strip().rstrip("/"),
        "AGENTGUARD_SKILL_AGENT_MODEL": model.strip(),
        "AGENTGUARD_SKILL_AGENT_API_KEY": api_key.strip(),
        "AGENTGUARD_SKILL_AGENT_BASE_URL": base_url.strip().rstrip("/"),
    }
    source = env_path.read_text(encoding="utf-8") if env_path.exists() else ""
    lines = source.splitlines(keepends=True)
    seen: set[str] = set()
    rewritten: list[str] = []
    for line in lines:
        match = _ASSIGNMENT.match(line.rstrip("\r\n"))
        key = match.group("key") if match else None
        if key not in updates:
            rewritten.append(line)
            continue
        ending = "\r\n" if line.endswith("\r\n") else "\n" if line.endswith("\n") else ""
        rewritten.append(f"{match.group('prefix')}{key}={_dotenv_value(updates[key])}{ending}")
        seen.add(key)
    if rewritten and not rewritten[-1].endswith(("\n", "\r")):
        rewritten.append("\n")
    for key, value in updates.items():
        if key not in seen:
            rewritten.append(f"{key}={_dotenv_value(value)}\n")

    payload = "".join(rewritten)
    mode = env_path.stat().st_mode & 0o777 if env_path.exists() else 0o600
    with tempfile.NamedTemporaryFile(
        mode="w",
        encoding="utf-8",
        dir=env_path.parent,
        prefix=f".{env_path.name}.",
        suffix=".tmp",
        delete=False,
    ) as temporary:
        temporary.write(payload)
        temporary.flush()
        os.fsync(temporary.fileno())
        temporary_path = Path(temporary.name)
    try:
        temporary_path.chmod(mode)
        os.replace(temporary_path, env_path)
    finally:
        temporary_path.unlink(missing_ok=True)
    return ModelConfigSnapshot(
        model=updates["AGENTGUARD_LLM_REVIEW_MODEL"],
        base_url=updates["AGENTGUARD_LLM_BASE_URL"],
        api_key_configured=bool(updates["AGENTGUARD_LLM_API_KEY"]),
    )


def _dotenv_value(value: str) -> str:
    if value and re.fullmatch(r"[A-Za-z0-9_./:@+\-=]+", value):
        return value
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'
