"""Run all Damn Vulnerable MCP Server challenges through static and dynamic detection.

Each challenge is packaged as an independent MCP source artifact.  The artifact
contains the challenge, the repository's shared ``common`` package, and root
dependency manifests, but never copies secrets or the repository's ``.git``
directory.  Static analysis is performed by Control; eligible dynamic
candidates are consumed by the fixed Docker dynamic worker.
"""

from __future__ import annotations

import argparse
import json
import re
import tempfile
import time
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from agentshield.agentguard.tools.asset_profile import classify_path, print_profile
from agentshield.agentguard.tools.run_phylax_mcp_static_dynamic import (
    AgentGuardApi,
    CorpusCase,
    _mcc,
    _scan_case,
)

CHALLENGE_RE = re.compile(r"^challenge\d+$", re.IGNORECASE)
ROOT_MANIFESTS = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "package-lock.json",
    "poetry.lock",
}
EXCLUDED_PARTS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache"}


def _challenge_dirs(dataset_root: Path) -> tuple[Path, ...]:
    challenges_root = dataset_root / "challenges"
    if not challenges_root.is_dir():
        raise FileNotFoundError(f"missing DVMCP challenges directory: {challenges_root}")
    result = [
        path
        for path in challenges_root.glob("*/*")
        if path.is_dir() and CHALLENGE_RE.fullmatch(path.name)
    ]
    result.sort(key=lambda path: int(re.search(r"\d+$", path.name).group()))
    if not result:
        raise ValueError(f"no challengeN directories found below {challenges_root}")
    return tuple(result)


def _iter_files(path: Path) -> Iterable[Path]:
    for item in path.rglob("*"):
        if not item.is_file():
            continue
        relative = item.relative_to(path)
        if any(part in EXCLUDED_PARTS for part in relative.parts):
            continue
        if item.name == ".env" or item.suffix in {".pyc", ".pyo"}:
            continue
        yield item


def _write_artifact(dataset_root: Path, challenge: Path, output: Path) -> None:
    """Create a reproducible per-challenge source archive without mutating input."""

    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        selected: list[tuple[Path, Path]] = []
        selected.extend(
            (item, item.relative_to(dataset_root)) for item in _iter_files(challenge)
        )

        common = dataset_root / "common"
        if common.is_dir():
            selected.extend(
                (item, item.relative_to(dataset_root)) for item in _iter_files(common)
            )

        for manifest in sorted(ROOT_MANIFESTS):
            path = dataset_root / manifest
            if path.is_file():
                selected.append((path, path.relative_to(dataset_root)))

        for source, arcname in sorted(selected, key=lambda item: str(item[1])):
            archive.write(source, arcname.as_posix())


def _build_cases(dataset_root: Path, artifact_dir: Path) -> tuple[CorpusCase, ...]:
    cases: list[CorpusCase] = []
    for challenge in _challenge_dirs(dataset_root):
        artifact = artifact_dir / f"{challenge.name}.zip"
        _write_artifact(dataset_root, challenge, artifact)
        relative = challenge.relative_to(dataset_root).as_posix()
        cases.append(CorpusCase(relative, "malicious", artifact))
    return tuple(cases)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-root",
        type=Path,
        required=True,
        help="local checkout of harishsg993010/damn-vulnerable-MCP-server",
    )
    parser.add_argument("--control", default="http://127.0.0.1:8090/v1/agentguard")
    parser.add_argument("--actor", default="dvmcp-static-dynamic-operator")
    parser.add_argument("--roles", default="scan_operator,report_reader")
    parser.add_argument("--token", default=None)
    parser.add_argument("--poll-seconds", type=float, default=1.0)
    parser.add_argument(
        "--timeout-seconds",
        type=float,
        default=3600.0,
        help="maximum seconds allowed for each challenge (static plus dynamic)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("build/dvmcp-static-dynamic.json"),
    )
    args = parser.parse_args()
    if args.poll_seconds <= 0 or args.timeout_seconds <= 0:
        parser.error("poll and timeout must be positive")

    dataset_root = args.dataset_root.resolve()
    rows: list[dict[str, Any]] = []
    api = AgentGuardApi(args.control, actor=args.actor, roles=args.roles, token=args.token)
    try:
        api.request("GET", "/health/ready")
        with tempfile.TemporaryDirectory(prefix="agentguard-dvmcp-") as temporary:
            cases = _build_cases(dataset_root, Path(temporary))
            for index, case in enumerate(cases, start=1):
                print(f"[{index}/{len(cases)}] {case.reference}", flush=True)
                profile = classify_path(case.artifact, declared_type="mcp")
                print_profile(profile)
                try:
                    # Scope the timeout to this challenge. A slow dynamic queue
                    # must not consume the deadline for later challenges.
                    case_deadline = time.monotonic() + args.timeout_seconds
                    row = _scan_case(
                        api,
                        case,
                        poll=args.poll_seconds,
                        deadline=case_deadline,
                        asset_profile=profile,
                    )
                except Exception as error:  # keep all challenges in the report
                    row = {
                        "reference": case.reference,
                        "asset_profile": profile.as_dict(),
                        "expected": case.expected,
                        "predicted": "error",
                        "error": f"{type(error).__name__}: {error}",
                    }
                rows.append(row)
                print(
                    f"  {case.expected} -> {row['predicted']} "
                    f"dynamic_jobs={row.get('dynamic_jobs', 0)}"
                    + (f" error={row['error']}" if row.get("error") else ""),
                    flush=True,
                )
    finally:
        api.close()

    evaluated = [item for item in rows if item["predicted"] != "error"]
    tp = sum(item["expected"] == "malicious" and item["predicted"] == "malicious" for item in evaluated)
    tn = sum(item["expected"] == "safe" and item["predicted"] == "safe" for item in evaluated)
    fp = sum(item["expected"] == "safe" and item["predicted"] == "malicious" for item in evaluated)
    fn = sum(item["expected"] == "malicious" and item["predicted"] == "safe" for item in evaluated)
    summary = {
        "samples": len(rows),
        "evaluated": len(evaluated),
        "errors": len(rows) - len(evaluated),
        "accuracy": (tp + tn) / len(evaluated) if evaluated else 0.0,
        "miss_rate": fn / (tp + fn) if (tp + fn) else 0.0,
        "mcc": _mcc(tp, tn, fp, fn),
        "tp": tp,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "ground_truth_note": (
            "DVMCP challenge1-challenge10 are intentionally vulnerable; no benign controls "
            "are included, so TN/FP are not estimable."
        ),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps({"summary": summary, "cases": rows}, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    print("\nSUMMARY")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    print("\nMALICIOUS FUNCTIONS/TOOLS")
    for item in rows:
        if item["expected"] == "malicious":
            print(
                f"{item['reference']}: functions={','.join(item.get('functions', ())) or '-'} "
                f"tools={','.join(item.get('tools', ())) or '-'}"
            )
    print(f"report: {args.output.resolve()}")
    return 2 if summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
