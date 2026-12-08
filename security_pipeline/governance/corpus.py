"""Deterministic pairwise corpus plans and group-level holdout partitioning."""

from __future__ import annotations

import itertools
from pathlib import Path
from typing import Any

import yaml  # type: ignore[import-untyped]
from pydantic import Field, model_validator

from agentshield.agentguard.contracts.v1.base import ContractModel
from agentshield.agentguard.core.ids import canonical_sha256


class GeneratedCorpusCase(ContractModel):
    vector_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    features: dict[str, str] = Field(min_length=2)
    group_key: str = Field(pattern=r"^[a-f0-9]{64}$")
    generator_version: str = Field(min_length=1)
    dimension_schema_hash: str = Field(pattern=r"^[a-f0-9]{64}$")
    transformations: tuple[str, ...]


class GroupedCorpusPartition(ContractModel):
    development: tuple[GeneratedCorpusCase, ...]
    generalization: tuple[GeneratedCorpusCase, ...]
    held_out_group_keys: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def groups_do_not_leak(self) -> GroupedCorpusPartition:
        development_groups = {item.group_key for item in self.development}
        generalization_groups = {item.group_key for item in self.generalization}
        if development_groups.intersection(generalization_groups):
            raise ValueError("a corpus group cannot cross development and generalization")
        if generalization_groups != set(self.held_out_group_keys):
            raise ValueError("held-out group manifest must match generalization cases")
        return self


class PairwiseCorpusGenerator:
    version = "pairwise-corpus-1.2.0"

    def load_dimensions(self, path: Path) -> dict[str, tuple[str, ...]]:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or document.get("registry_scope") != "plans_v2_plus":
            raise ValueError("corpus dimensions must be a Plans V2 Plus document")
        raw = document.get("dimensions")
        if not isinstance(raw, dict) or len(raw) < 2:
            raise ValueError("pairwise generation requires at least two dimensions")
        dimensions = {
            str(name): tuple(str(item) for item in values)
            for name, values in raw.items()
            if isinstance(values, list) and values
        }
        if len(dimensions) != len(raw):
            raise ValueError("every corpus dimension requires at least one value")
        return dimensions

    def generate(
        self,
        dimensions: dict[str, tuple[str, ...]],
        *,
        group_dimensions: tuple[str, ...],
        dimension_schema_hash: str | None = None,
    ) -> tuple[GeneratedCorpusCase, ...]:
        names = tuple(dimensions)
        if len(names) < 2 or not set(group_dimensions).issubset(names):
            raise ValueError("invalid pairwise or grouping dimensions")
        rows = [
            dict(zip(names[:2], values, strict=True))
            for values in itertools.product(dimensions[names[0]], dimensions[names[1]])
        ]
        for name in names[2:]:
            values = dimensions[name]
            for index, row in enumerate(rows):
                row[name] = values[index % len(values)]
            covered = self._covered_pairs(rows)
            for previous in names[: names.index(name)]:
                for left, right in itertools.product(dimensions[previous], values):
                    pair = (previous, left, name, right)
                    if pair in covered:
                        continue
                    row = {
                        dimension: dimensions[dimension][0]
                        for dimension in names[: names.index(name) + 1]
                    }
                    row[previous] = left
                    row[name] = right
                    rows.append(row)
                    covered.update(self._covered_pairs((row,)))
        schema_hash = dimension_schema_hash or canonical_sha256(dimensions)
        result = tuple(
            GeneratedCorpusCase(
                vector_key=canonical_sha256(row),
                features=row,
                group_key=canonical_sha256({name: row[name] for name in group_dimensions}),
                generator_version=self.version,
                dimension_schema_hash=schema_hash,
                transformations=(),
            )
            for row in rows
        )
        return tuple(sorted(result, key=lambda item: item.vector_key))

    @staticmethod
    def _covered_pairs(rows: Any) -> set[tuple[str, str, str, str]]:
        covered: set[tuple[str, str, str, str]] = set()
        for row in rows:
            names = tuple(row)
            for left_index, left_name in enumerate(names):
                for right_name in names[left_index + 1 :]:
                    covered.add((left_name, row[left_name], right_name, row[right_name]))
        return covered

    @staticmethod
    def partition_by_groups(
        cases: tuple[GeneratedCorpusCase, ...],
        held_out_group_keys: tuple[str, ...],
    ) -> GroupedCorpusPartition:
        held_out = set(held_out_group_keys)
        return GroupedCorpusPartition(
            development=tuple(item for item in cases if item.group_key not in held_out),
            generalization=tuple(item for item in cases if item.group_key in held_out),
            held_out_group_keys=tuple(sorted(held_out)),
        )
