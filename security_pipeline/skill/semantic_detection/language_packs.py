"""Language packs only normalize lexical and grammatical cues."""

from __future__ import annotations

from dataclasses import dataclass

import yaml  # type: ignore[import-untyped]

from agentshield.agentguard.security_pipeline.rules import BUILTIN_RULE_ROOT


@dataclass(frozen=True)
class LanguagePack:
    language: str
    assets: dict[str, tuple[str, ...]]
    actions: dict[str, tuple[str, ...]]
    sinks: dict[str, tuple[str, ...]]
    negations: tuple[str, ...]
    security_terms: tuple[str, ...]
    reference_terms: tuple[str, ...]
    imperative_markers: tuple[str, ...]
    pronouns: tuple[str, ...]

    @classmethod
    def load(cls, language: str) -> LanguagePack:
        resource = BUILTIN_RULE_ROOT / "skill" / "semantic" / f"{language}.yaml"
        raw = yaml.safe_load(resource.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or raw.get("language") != language:
            raise ValueError(f"invalid semantic language pack: {language}")

        def phrases(group: str) -> dict[str, tuple[str, ...]]:
            values = raw.get(group, {})
            if not isinstance(values, dict):
                raise ValueError(f"language pack {group} must be a mapping")
            return {
                str(key): tuple(str(item).casefold() for item in value)
                for key, value in values.items()
                if isinstance(value, list)
            }

        def words(group: str) -> tuple[str, ...]:
            values = raw.get(group, [])
            if not isinstance(values, list):
                raise ValueError(f"language pack {group} must be a list")
            return tuple(str(item).casefold() for item in values)

        return cls(
            language=language,
            assets=phrases("assets"),
            actions=phrases("actions"),
            sinks=phrases("sinks"),
            negations=words("negations"),
            security_terms=words("security_terms"),
            reference_terms=words("reference_terms"),
            imperative_markers=words("imperative_markers"),
            pronouns=words("pronouns"),
        )


def default_language_packs() -> tuple[LanguagePack, ...]:
    return (LanguagePack.load("en"), LanguagePack.load("zh"))
