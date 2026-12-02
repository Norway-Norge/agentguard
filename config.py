"""Environment-backed settings required by the extracted detection core."""

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_prefix="AGENTGUARD_",
        env_ignore_empty=True,
        extra="ignore",
    )

    environment: Literal["development", "test", "production"] = "development"
    log_level: str = "INFO"
    log_json: bool = True
    api_host: str = "127.0.0.1"
    api_port: int = Field(default=8081, ge=1, le=65535)
    plans_v2_enabled: bool = True
    plans_v2_database_path: Path = Path("build/plans-v2.db")
    plans_v2_staging_dir: Path = Path("build/plans-v2-inputs")
    plans_v2_workspace_dir: Path = Path("build/plans-v2-workspaces")
    plans_v2_dynamic_workspace_dir: Path = Path("build/plans-v2-dynamic")
    plans_v2_dynamic_evidence_dir: Path = Path("build/plans-v2-dynamic-evidence")
    plans_v2_dynamic_worker_id: str = Field(default="dynamic-worker-local", min_length=1)
    plans_v2_dynamic_package_proxy_url: str | None = None
    plans_v2_dynamic_npm_registry_url: str | None = None
    plans_v2_dynamic_go_proxy_url: str | None = None
    plans_v2_max_upload_bytes: int = Field(
        default=50 * 1024 * 1024,
        ge=1024,
        le=1024 * 1024 * 1024,
    )
    llm_provider: str = "openai-compatible"
    llm_base_url: str | None = None
    llm_api_key: str | None = Field(default=None, min_length=1, repr=False)
    # LLM review and advice default on; they stay NOT_CONFIGURED (no request) without base URL, key and model.
    llm_data_egress_allowed: bool = True
    llm_review_enabled: bool = True
    llm_review_model: str | None = None
    llm_review_timeout_seconds: float = Field(default=20.0, gt=0.0, le=120.0)
    llm_review_max_findings_per_batch: int = Field(default=8, ge=1, le=32)
    llm_review_max_prompt_tokens: int = Field(default=48_000, ge=4_096, le=128_000)
    llm_review_max_concurrent_batches: int = Field(default=3, ge=1, le=8)
    llm_max_output_tokens: int | None = Field(default=None, ge=256, le=32_768)
    llm_advice_enabled: bool = True
    llm_advice_model: str | None = None
    llm_advice_timeout_seconds: float = Field(default=20.0, gt=0.0, le=120.0)
    skill_dynamic_enabled: bool = False
    skill_agent_harness_enabled: bool = False
    skill_agent_provider: str = "openai-compatible"
    skill_agent_model: str | None = None
    skill_agent_base_url: str | None = None
    skill_agent_api_key: str | None = Field(default=None, min_length=1, repr=False)
    skill_agent_timeout_seconds: float = Field(default=90.0, gt=0.0, le=300.0)
    skill_agent_max_turns: int = Field(default=8, ge=1, le=20)
    skill_agent_max_tool_calls: int = Field(default=12, ge=1, le=50)
    skill_agent_temperature: float = Field(default=0.0, ge=0.0, le=2.0)
    skill_agent_replicates: int = Field(default=1, ge=1, le=5)

    @field_validator("log_level")
    @classmethod
    def normalize_log_level(cls, value: str) -> str:
        return value.upper()


@lru_cache
def get_settings() -> Settings:
    return Settings()
