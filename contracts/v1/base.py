"""Shared primitives for version 1 contracts."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Annotated

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

SCHEMA_VERSION = "1.1.0"
SUPPORTED_SCHEMA_MAJOR = 1

type JsonValue = str | int | float | bool | None | list[JsonValue] | dict[str, JsonValue]
Confidence = Annotated[float, Field(ge=0.0, le=1.0)]
NonNegativeFloat = Annotated[float, Field(ge=0.0)]
NonNegativeInt = Annotated[int, Field(ge=0)]


def _as_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamp must include a timezone")
    return value.astimezone(UTC)


UtcDatetime = Annotated[datetime, AfterValidator(_as_utc)]


class ContractModel(BaseModel):
    """Base model shared by every public v1 contract."""

    model_config = ConfigDict(
        extra="ignore",
        frozen=True,
        str_strip_whitespace=True,
        validate_default=True,
    )

    schema_version: str = SCHEMA_VERSION

    @field_validator("schema_version")
    @classmethod
    def validate_schema_version(cls, value: str) -> str:
        parts = value.split(".")
        if len(parts) != 3 or not all(part.isdigit() for part in parts):
            raise ValueError("schema_version must use MAJOR.MINOR.PATCH")
        if int(parts[0]) != SUPPORTED_SCHEMA_MAJOR:
            raise ValueError(f"unsupported schema major version: {parts[0]}")
        return value
