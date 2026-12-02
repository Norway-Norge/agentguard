"""Content-addressed dynamic evidence storage."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agentshield.agentguard.core.ids import canonical_sha256


class DynamicEvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def save_json(self, kind: str, payload: Any) -> str:
        digest = canonical_sha256(payload)
        destination = self.root / "sha256" / digest[:2] / f"{digest}.json"
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.exists():
            destination.write_text(
                json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")),
                encoding="utf-8",
            )
        return f"dynamic-evidence://sha256/{digest}"
