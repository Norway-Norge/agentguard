"""Sensitive-value redaction before logging or serialization."""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from typing import Any

from agentshield.agentguard.contracts.v1 import SensitiveDataClass
from agentshield.agentguard.contracts.v1.base import JsonValue
from agentshield.agentguard.core.ids import canonical_sha256

_SENSITIVE_KEYS = (
    (
        SensitiveDataClass.SECRET,
        re.compile(
            r"(^|_)(authorization|cookie|password|passwd|secret|token|api_key|private_key)($|_)",
            re.IGNORECASE,
        ),
    ),
    (
        SensitiveDataClass.TENANT_DATA,
        re.compile(r"(^|_)(tenant_data|customer_data|customer_record|records)($|_)", re.I),
    ),
    (
        SensitiveDataClass.PROMPT_CONTENT,
        re.compile(r"(^|_)(prompt|prompt_content|messages|system_prompt)($|_)", re.I),
    ),
    (
        SensitiveDataClass.COMMAND,
        re.compile(r"(^|_)(command|cmd|argv|shell_command)($|_)", re.I),
    ),
    (
        SensitiveDataClass.PATH,
        re.compile(r"(^|_)(path|file_path|target_path|working_directory)($|_)", re.I),
    ),
)
_FINGERPRINT = re.compile(r"^\[[A-Z_]+:sha256:[0-9a-f]{12}\]$")
_AUDITABLE_HASH_KEY = re.compile(r"(?:_hash|_digest)$", re.IGNORECASE)
_SHA256_VALUE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_COMMAND_METADATA_KEYS = {
    "command_graph_parser_version",
    "command_graph_strategy",
    "command_execution_subject",
    "static_command_confirmed",
}
_SECRET_KEY = re.compile(
    r"(authorization|cookie|api[-_]?key|access[-_]?token|refresh[-_]?token|"
    r"password|private[-_]?key|client[-_]?secret|credential)",
    re.IGNORECASE,
)
_SECRET_TEXT = re.compile(
    r"(?i)\b(authorization|cookie|api[-_ ]?key|access[-_ ]?token|password|"
    r"private[-_ ]?key|client[-_ ]?secret|credential)\b\s*[:=]\s*([^\s,;]+)"
)
_AUDITABLE_SECRET_SUFFIXES = (
    "_id",
    "_reference",
    "_references",
    "_digest",
    "_hash",
    "_summary",
)


def _fingerprint(label: SensitiveDataClass, value: Any) -> str:
    return f"[{label.value}:sha256:{canonical_sha256(value)[:12]}]"


def _key_classification(key: str) -> SensitiveDataClass | None:
    for label, pattern in _SENSITIVE_KEYS:
        if pattern.search(key):
            return label
    return None


def _redact_known_sensitive_keys(value: Any) -> Any:
    if isinstance(value, Mapping):
        redacted = {}
        for key, item in value.items():
            normalized_key = str(key)
            label = _key_classification(normalized_key)
            auditable_hash = bool(
                isinstance(item, str)
                and _AUDITABLE_HASH_KEY.search(normalized_key)
                and _SHA256_VALUE.fullmatch(item)
            )
            if label is not None and not (
                normalized_key in _SAFE_COMMAND_METADATA_KEYS
                or auditable_hash
                or (isinstance(item, str) and _FINGERPRINT.fullmatch(item))
            ):
                redacted[normalized_key] = f"[{label.value}:REDACTED]"
            else:
                redacted[normalized_key] = _redact_known_sensitive_keys(item)
        return redacted
    if isinstance(value, list):
        return [_redact_known_sensitive_keys(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_known_sensitive_keys(item) for item in value)
    return value


def _set_path(target: dict[str, Any], path: str, label: SensitiveDataClass) -> None:
    parts = path.split(".")
    current: dict[str, Any] = target
    for part in parts[:-1]:
        child = current.get(part)
        if not isinstance(child, dict):
            return
        current = child
    leaf = parts[-1]
    if leaf in current:
        current[leaf] = _fingerprint(label, current[leaf])


def redact_mapping(
    payload: Mapping[str, Any],
    classifications: Mapping[str, SensitiveDataClass],
) -> dict[str, Any]:
    """Redact classified dot paths and common secret-shaped keys."""

    result = copy.deepcopy(dict(payload))
    for path, label in classifications.items():
        _set_path(result, path, label)
    redacted = _redact_known_sensitive_keys(result)
    assert isinstance(redacted, dict)
    return redacted


def redact_for_logging(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Apply conservative key-based redaction to log context."""

    redacted = _redact_known_sensitive_keys(dict(payload))
    assert isinstance(redacted, dict)
    return redacted


def _is_secret_field(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    return bool(_SECRET_KEY.search(key)) and not normalized.endswith(
        _AUDITABLE_SECRET_SUFFIXES
    )


def redact_secret_payload(value: JsonValue) -> JsonValue:
    """Redact secret-shaped values while retaining deterministic audit fingerprints."""

    if isinstance(value, dict):
        result: dict[str, JsonValue] = {}
        for key, item in value.items():
            result[key] = (
                f"[REDACTED:sha256:{canonical_sha256(item)[:16]}]"
                if _is_secret_field(key) and not isinstance(item, bool)
                else redact_secret_payload(item)
            )
        return result
    if isinstance(value, list):
        return [redact_secret_payload(item) for item in value]
    return value


def contains_plaintext_secret(value: JsonValue) -> bool:
    """Return whether a payload still contains a secret-shaped plaintext value."""

    if isinstance(value, dict):
        for key, item in value.items():
            if _is_secret_field(key) and not (
                isinstance(item, bool)
                or (isinstance(item, str) and item.startswith("[REDACTED:sha256:"))
            ):
                return True
            if contains_plaintext_secret(item):
                return True
    elif isinstance(value, list):
        return any(contains_plaintext_secret(item) for item in value)
    return False


def redact_secret_text(value: str) -> str:
    """Redact inline secret assignments while retaining semantic context."""

    return _SECRET_TEXT.sub(
        lambda match: (
            f"{match.group(1)}="
            f"[REDACTED:sha256:{canonical_sha256(match.group(2))[:16]}]"
        ),
        value,
    )
