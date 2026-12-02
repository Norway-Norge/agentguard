"""Stable identifiers and canonical hashes."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import time
import unicodedata
from collections.abc import Mapping, Sequence
from typing import Any
from uuid import UUID

_ID_KIND = re.compile(r"^[a-z][a-z0-9_]*$")


def _normalize(value: Any) -> Any:
    if isinstance(value, str):
        return unicodedata.normalize("NFKC", value).strip().replace("\\", "/")
    if isinstance(value, Mapping):
        return {str(key): _normalize(item) for key, item in sorted(value.items())}
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        return [_normalize(item) for item in value]
    return value


def canonical_sha256(value: Any) -> str:
    payload = json.dumps(
        _normalize(value),
        ensure_ascii=False,
        separators=(",", ":"),
        sort_keys=True,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


def stable_id(kind: str, *components: Any) -> str:
    """Return a stable ID for normalized identity components."""

    if not _ID_KIND.fullmatch(kind):
        raise ValueError("kind must use lowercase letters, digits, and underscores")
    if not components:
        raise ValueError("at least one identity component is required")
    return f"{kind}_{canonical_sha256(components)[:26]}"


def new_sortable_id(timestamp_ms: int | None = None) -> str:
    """Create an RFC 9562 UUIDv7 string."""

    timestamp = int(time.time() * 1000) if timestamp_ms is None else timestamp_ms
    if not 0 <= timestamp < 1 << 48:
        raise ValueError("timestamp_ms is outside the UUIDv7 range")
    value = timestamp << 80
    value |= 0x7 << 76
    value |= secrets.randbits(12) << 64
    value |= 0b10 << 62
    value |= secrets.randbits(62)
    return str(UUID(int=value))
