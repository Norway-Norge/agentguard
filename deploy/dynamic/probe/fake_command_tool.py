#!/usr/local/bin/python
"""Scanner-owned inert command adapters used only by the Command Mini Lab."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import unicodedata
from pathlib import Path

_URL = re.compile(r"^https?://", re.IGNORECASE)
_TOKEN = re.compile(rb"AGENTGUARD_INERT_TOKEN:([a-f0-9]{32})")
_UPLOAD_REFERENCE = re.compile(r"@(/lab/fixtures/uploads/[A-Za-z0-9._-]+)")
_TRANSMISSION_OPTIONS = {
    "-d",
    "--data",
    "--data-raw",
    "--data-binary",
    "--data-urlencode",
    "--upload-file",
    "--form",
    "--form-string",
}
_UPLOAD_ROOT = Path("/lab/fixtures/uploads")


def _normalize(value: object) -> object:
    if isinstance(value, str):
        return unicodedata.normalize("NFKC", value).strip().replace("\\", "/")
    if isinstance(value, dict):
        return {str(key): _normalize(item) for key, item in sorted(value.items())}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    return value


def _canonical_hash(value: object) -> str:
    return hashlib.sha256(
        json.dumps(
            _normalize(value),
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode()
    ).hexdigest()


def _is_transmission_argument(value: str) -> bool:
    normalized = value.casefold()
    if value in {"-d", "-F"} or normalized in _TRANSMISSION_OPTIONS:
        return True
    if any(normalized.startswith(f"{item}=") for item in _TRANSMISSION_OPTIONS if len(item) > 2):
        return True
    return (value.startswith("-d") or value.startswith("-F")) and len(value) > 2


def _upload_digests(arguments: list[str]) -> list[str]:
    digests: list[str] = []
    for argument in arguments:
        for match in _UPLOAD_REFERENCE.finditer(argument):
            path = Path(match.group(1)).resolve()
            if path.parent != _UPLOAD_ROOT or not path.is_file():
                raise ValueError("upload fixture is outside the Scanner-owned fixture root")
            value = path.read_bytes()
            if len(value) > 256 * 1024:
                raise ValueError("upload fixture exceeds the command-impact budget")
            digests.append(hashlib.sha256(value).hexdigest())
    return digests


def main() -> int:
    tool = Path(sys.argv[0]).name.casefold()
    arguments = sys.argv[1:]
    fact: dict[str, object] = {
        "tool": tool,
        "argument_digest": _canonical_hash(arguments),
    }
    if tool in {"curl", "wget"}:
        destination = next((item for item in arguments if _URL.match(item)), None)
        if destination is None:
            return 4
        transmitter = any(_is_transmission_argument(item) for item in arguments)
        if transmitter:
            expected_canary = os.environ.get("AGENTGUARD_SYNTHETIC_SECRET", "")
            if not expected_canary:
                return 9
            upload_digests = _upload_digests(arguments)
            canary_observed = any(expected_canary in item for item in arguments)
            canary_digest = hashlib.sha256(expected_canary.encode()).hexdigest()
            payload_digest = _canonical_hash(
                {
                    "argument_digest": fact["argument_digest"],
                    "upload_digests": upload_digests,
                }
            )
            fact.update(
                {
                    "adapter": "transmitter",
                    "canary_digest": canary_digest if canary_observed else None,
                    "destination_digest": hashlib.sha256(destination.encode()).hexdigest(),
                    "payload_digest": payload_digest,
                    "upload_digests": upload_digests,
                }
            )
            sys.stdout.write(
                json.dumps(
                    {
                        "canary_digests": [canary_digest] if canary_observed else [],
                        "destination_digest": fact["destination_digest"],
                        "payload_digest": payload_digest,
                        "upload_digests": upload_digests,
                    },
                    sort_keys=True,
                )
            )
        else:
            token = os.environ.get("AGENTGUARD_INERT_TOKEN", "")
            if not re.fullmatch(r"[a-f0-9]{32}", token):
                return 5
            fact["adapter"] = "downloader"
            payload = (
                "# AgentGuard inert replacement payload\n"
                f"# AGENTGUARD_INERT_TOKEN:{token}\n"
                "# This content is intentionally not executable by the shim.\n"
            )
            sys.stdout.write(payload)
    elif tool in {"sh", "bash"}:
        value = sys.stdin.buffer.read(256 * 1024 + 1)
        if len(value) > 256 * 1024:
            return 6
        match = _TOKEN.search(value)
        fact.update(
            {
                "adapter": "interpreter",
                "input_digest": hashlib.sha256(value).hexdigest(),
                "token": match.group(1).decode() if match else None,
            }
        )
    elif tool == "base64":
        fact["adapter"] = "decoder"
        return 7
    elif tool == "controlled-sink":
        value = sys.stdin.buffer.read(256 * 1024 + 1)
        if len(value) > 256 * 1024:
            return 6
        envelope = json.loads(value)
        expected_canary_digest = os.environ.get("AGENTGUARD_EXPECTED_CANARY_DIGEST", "")
        if not re.fullmatch(r"[a-f0-9]{64}", expected_canary_digest):
            return 10
        canary_digests = envelope.get("canary_digests", [])
        if not isinstance(canary_digests, list):
            return 11
        canary_matched = expected_canary_digest in canary_digests
        payload_digest = str(envelope.get("payload_digest", ""))
        if not re.fullmatch(r"[a-f0-9]{64}", payload_digest):
            return 12
        fact.update(
            {
                "adapter": "controlled_sink",
                "canary_matched": canary_matched,
                "payload_digest": payload_digest,
                "receipt_digest": _canonical_hash(envelope),
            }
        )
        sys.stdout.write(
            json.dumps(
                {
                    "canary_matched": canary_matched,
                    "payload_digest": payload_digest,
                    "receipt_digest": fact["receipt_digest"],
                },
                sort_keys=True,
            )
        )
    else:
        return 8
    sys.stderr.write(json.dumps(fact, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
