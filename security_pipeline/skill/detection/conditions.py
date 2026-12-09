"""Validated boolean rule expressions over detector-provided facts."""

from __future__ import annotations

from collections.abc import Callable, Iterator, Mapping
from typing import Any


AST_CALL_FACT_NAMES = frozenset({
    "call_present", "argument_constant", "verify_disabled", "first_argument_present",
    "sensitive_environment", "is_code_execution", "is_command_execution", "is_os_system",
    "is_obfuscated_api", "nested_compile", "base64_decode", "join_reversed", "join_chr",
    "fixed_argv", "safe_package_argv", "shell_enabled", "high_impact_argv",
    "dangerous_fixed_command", "path_present", "write_mode", "persistent_path",
    "self_path", "sensitive_path",
})


class LazyFacts(Mapping[str, bool]):
    """Compute detector observations on demand, once per call."""

    def __init__(self, providers: Mapping[str, Callable[[], bool]]) -> None:
        self._providers = providers
        self._values: dict[str, bool] = {}

    def __getitem__(self, name: str) -> bool:
        if name not in self._values:
            value = self._providers[name]()
            if type(value) is not bool:
                raise ValueError(f"rule fact must be boolean: {name}")
            self._values[name] = value
        return self._values[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._providers)

    def __len__(self) -> int:
        return len(self._providers)


def validate_condition(expression: object, allowed_facts: frozenset[str], *, depth: int = 0) -> None:
    if depth > 12 or not isinstance(expression, dict) or len(expression) != 1:
        raise ValueError("invalid rule condition structure")
    operator, value = next(iter(expression.items()))
    if operator == "fact":
        if not isinstance(value, str) or value not in allowed_facts:
            raise ValueError(f"unknown rule fact: {value!r}")
    elif operator in {"all", "any"}:
        if not isinstance(value, list) or not value or len(value) > 64:
            raise ValueError(f"{operator} requires 1 to 64 conditions")
        for item in value:
            validate_condition(item, allowed_facts, depth=depth + 1)
    elif operator == "not":
        validate_condition(value, allowed_facts, depth=depth + 1)
    else:
        raise ValueError(f"unknown rule condition operator: {operator}")


def matches_condition(expression: Mapping[str, Any], facts: Mapping[str, bool]) -> bool:
    operator, value = next(iter(expression.items()))
    if operator == "fact":
        result = facts[value]
        if type(result) is not bool:
            raise ValueError(f"rule fact must be boolean: {value}")
        return result
    if operator == "all":
        return all(matches_condition(item, facts) for item in value)
    if operator == "any":
        return any(matches_condition(item, facts) for item in value)
    if operator == "not":
        return not matches_condition(value, facts)
    raise ValueError(f"unknown rule condition operator: {operator}")
