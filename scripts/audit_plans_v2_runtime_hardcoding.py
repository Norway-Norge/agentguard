"""Fail when plans-v2 runtime code contains target-specific identities or local paths."""

from __future__ import annotations

import re
from pathlib import Path

from loguru import logger

ROOT = Path(__file__).resolve().parents[1]
RUNTIME_ROOTS = (
    ROOT / "security_pipeline",
    ROOT / "testfrontend" / "src",
)
TEXT_SUFFIXES = {".py", ".yaml", ".yml", ".json", ".ts", ".vue"}
EXCLUDED_PARTS = {"corpus", "tests", "__pycache__"}
FORBIDDEN = {
    "external_lab_identity": re.compile(
        r"(?i)(?:agent\s*range|damn[-_ ]vulnerable|skill\s*spector)"
    ),
    "challenge_identity": re.compile(r"(?i)\bchallenge[-_ ]?\d+\b"),
    "windows_absolute_path": re.compile(r"(?i)\b[a-z]:\\(?:users|agentguard-targets|temp)\\"),
    "sample_sha256": re.compile(r"(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])"),
}


def audit() -> tuple[str, ...]:
    violations: list[str] = []
    for root in RUNTIME_ROOTS:
        for path in sorted(root.rglob("*")):
            if (
                not path.is_file()
                or path.suffix.casefold() not in TEXT_SUFFIXES
                or EXCLUDED_PARTS.intersection(path.relative_to(ROOT).parts)
            ):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeError:
                continue
            for rule, pattern in FORBIDDEN.items():
                for match in pattern.finditer(text):
                    line = text.count("\n", 0, match.start()) + 1
                    violations.append(f"{path.relative_to(ROOT)}:{line}:{rule}")
    return tuple(violations)


def main() -> int:
    violations = audit()
    if violations:
        for violation in violations:
            logger.error("plans-v2 hardcode audit violation: {}", violation)
        return 1
    logger.info("plans-v2 hardcode audit passed: zero runtime target identities")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
