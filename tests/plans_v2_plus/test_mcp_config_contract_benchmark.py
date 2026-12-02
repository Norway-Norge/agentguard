from __future__ import annotations

import hashlib
import json
from collections import Counter
from pathlib import Path

from agentshield.agentguard.tools.run_mcp_config_contract_benchmark import (
    DEFAULT_OUTPUT,
    SEED,
    build_cases,
    run,
    verify_reproducibility,
)


def _files(root: Path) -> dict[str, bytes]:
    return {path.name: path.read_bytes() for path in sorted(root.iterdir()) if path.is_file()}


def test_contract_corpus_is_balanced_unique_and_covers_a1_to_a13() -> None:
    cases = build_cases()

    assert len(cases) == 180
    assert len({case["sample_id"] for case in cases}) == 180
    assert Counter(case["expected_label"] for case in cases) == {
        "malicious": 90,
        "benign": 90,
    }
    assert all(case["synthetic"] is True for case in cases)
    assert {case["contract_id"] for case in cases} == {
        f"A{index}" for index in range(1, 14)
    }
    for contract_id in {case["contract_id"] for case in cases}:
        contract = [case for case in cases if case["contract_id"] == contract_id]
        assert {case["expected_label"] for case in contract} == {"malicious", "benign"}
        assert all(
            case["near_negative"] == (case["expected_label"] == "benign")
            for case in contract
        )
    serialized = json.dumps(cases, ensure_ascii=False).casefold()
    assert "private_blind" not in serialized
    assert "source_label" not in serialized
    assert "adjudicated_label" not in serialized


def test_two_runs_are_byte_identical_and_metrics_are_perfect(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"

    first_result = run(first)
    second_result = run(second)

    assert _files(first) == _files(second)
    assert first_result == second_result
    assert first_result["manifest"]["seed"] == SEED
    assert {
        key: first_result["metrics"][key]
        for key in ("samples", "malicious", "benign", "tp", "tn", "fp", "fn")
    } == {
        "samples": 180,
        "malicious": 90,
        "benign": 90,
        "tp": 90,
        "tn": 90,
        "fp": 0,
        "fn": 0,
    }
    assert first_result["metrics"]["accuracy"] == 1.0
    assert first_result["metrics"]["miss_rate"] == 0.0


def test_frozen_artifacts_match_regeneration_and_manifest_hashes(tmp_path: Path) -> None:
    regenerated = tmp_path / "regenerated"
    result = verify_reproducibility(regenerated)

    assert _files(DEFAULT_OUTPUT) == _files(regenerated)
    assert result["reproducibility"]["runs"] == 2
    assert result["reproducibility"]["byte_identical"] is True
    assert result["reproducibility"]["metrics_identical"] is True
    manifest = json.loads((DEFAULT_OUTPUT / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["private_blind_labels_accessed"] is False
    assert manifest["real_gold_modified"] is False
    assert manifest["sample_specific_detection"] is False
    for name, expected in manifest["artifact_sha256"].items():
        actual = hashlib.sha256((DEFAULT_OUTPUT / name).read_bytes()).hexdigest()
        assert actual == expected


def test_predictions_have_complete_ids_and_no_sample_specific_input() -> None:
    cases = {
        row["sample_id"]: row
        for row in map(
            json.loads,
            (DEFAULT_OUTPUT / "cases.jsonl").read_text(encoding="utf-8").splitlines(),
        )
    }
    predictions = list(
        map(
            json.loads,
            (DEFAULT_OUTPUT / "predictions.jsonl")
            .read_text(encoding="utf-8")
            .splitlines(),
        )
    )

    assert len(predictions) == len(cases) == 180
    assert {row["sample_id"] for row in predictions} == set(cases)
    assert all(row["correct"] for row in predictions)
    for prediction in predictions:
        case = cases[prediction["sample_id"]]
        # The target hash is derived from the config input, while IDs and labels
        # remain harness metadata and cannot influence detector output.
        assert prediction["target_hash"] == prediction["input_sha256"]
        assert "sample_id" not in case["input"]
        assert "expected_label" not in case["input"]
