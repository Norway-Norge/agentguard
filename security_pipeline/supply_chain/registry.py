"""Provider-neutral dependency registry enrichment shared by Skill and MCP."""

from __future__ import annotations

from collections.abc import Mapping
from enum import StrEnum
from typing import Protocol

from pydantic import Field

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.security_pipeline.input_context.models import DependencyAsset, RelativePath


class RegistryLookupStatus(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"


class RegistryCoordinate(ContractModel):
    ecosystem: str = Field(min_length=1)
    name: str = Field(min_length=1)
    version_spec: str | None = None
    resolved_version: str | None = None
    source_file: RelativePath
    source_line: int | None = Field(default=None, ge=1)
    declared_integrity: str | None = None

    @classmethod
    def from_dependency(cls, dependency: DependencyAsset) -> RegistryCoordinate:
        return cls(
            ecosystem=dependency.ecosystem.casefold(),
            name=dependency.name,
            version_spec=dependency.version_spec,
            resolved_version=dependency.resolved_version,
            source_file=dependency.source_file,
            source_line=dependency.source_line,
            declared_integrity=dependency.integrity,
        )


class RegistryEntry(ContractModel):
    ecosystem: str = Field(min_length=1)
    name: str = Field(min_length=1)
    registry_url: str = Field(min_length=1)
    resolved_version: str | None = None
    publisher: str | None = None
    source_repository: str | None = None
    integrity: str | None = None
    lifecycle_scripts: dict[str, str] = Field(default_factory=dict)
    advisory_ids: tuple[str, ...] = ()
    provenance_refs: tuple[str, ...] = ()


class RegistryResolution(ContractModel):
    coordinate: RegistryCoordinate
    status: RegistryLookupStatus
    entry: RegistryEntry | None = None
    resolver_id: str = Field(min_length=1)
    error_type: str | None = None


class RegistryResolver(Protocol):
    resolver_id: str

    def resolve(self, coordinate: RegistryCoordinate) -> RegistryEntry | None: ...


class RegistryScanner:
    """Dispatch coordinates only to explicitly configured resolvers."""

    def __init__(self, resolvers: Mapping[str, RegistryResolver]) -> None:
        self._resolvers = {
            ecosystem.casefold(): resolver for ecosystem, resolver in resolvers.items()
        }

    def scan(self, dependencies: tuple[DependencyAsset, ...]) -> tuple[RegistryResolution, ...]:
        results: list[RegistryResolution] = []
        seen: set[tuple[str, str, str, str, str]] = set()
        for dependency in dependencies:
            coordinate = RegistryCoordinate.from_dependency(dependency)
            key = (
                coordinate.ecosystem,
                coordinate.name.casefold(),
                coordinate.resolved_version or "",
                coordinate.version_spec or "",
                str(coordinate.source_file),
            )
            if key in seen:
                continue
            seen.add(key)
            resolver = self._resolvers.get(coordinate.ecosystem)
            if resolver is None:
                continue
            try:
                entry = resolver.resolve(coordinate)
            except Exception as error:
                results.append(
                    RegistryResolution(
                        coordinate=coordinate,
                        status=RegistryLookupStatus.UNAVAILABLE,
                        resolver_id=resolver.resolver_id,
                        error_type=type(error).__name__,
                    )
                )
                continue
            if entry is not None and (
                entry.ecosystem.casefold() != coordinate.ecosystem
                or entry.name.casefold() != coordinate.name.casefold()
            ):
                results.append(
                    RegistryResolution(
                        coordinate=coordinate,
                        status=RegistryLookupStatus.UNAVAILABLE,
                        resolver_id=resolver.resolver_id,
                        error_type="RegistryIdentityMismatch",
                    )
                )
                continue
            results.append(
                RegistryResolution(
                    coordinate=coordinate,
                    status=(
                        RegistryLookupStatus.FOUND
                        if entry is not None
                        else RegistryLookupStatus.NOT_FOUND
                    ),
                    entry=entry,
                    resolver_id=resolver.resolver_id,
                )
            )
        return tuple(results)


__all__ = [
    "RegistryCoordinate",
    "RegistryEntry",
    "RegistryLookupStatus",
    "RegistryResolution",
    "RegistryResolver",
    "RegistryScanner",
]
