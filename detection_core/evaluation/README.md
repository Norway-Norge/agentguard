# Asset-risk evaluation

`English` · [中文](README_zh.md) · Parent: [detection_core](../README.md)

Benchmark evaluation for fused static and dynamic scans. It compares persisted scan
reports against an external asset-level ground-truth manifest and produces confusion
matrix metrics, per-asset outcomes, and an exportable report.

## Contents

| File | Purpose |
| --- | --- |
| `models.py` | Strict contracts: `EvaluationModel`, `ClassificationOutcome`, `AssetGroundTruth`, `BenchmarkManifest` |
| `service.py` | `AssetRiskEvaluationService` — joins reports to ground truth, decides outcomes, assembles results |
| `metrics.py` | `calculate_metrics` — confusion matrix, precision/recall/F1, miss and false-positive rates |
| `storage.py` | `SQLiteEvaluationRepository` — reproducible persistence of each evaluation run |
| `api.py` | `create_evaluation_router` — HTTP routes for running an evaluation and exporting the report |

## Notes

- An asset without complete evidence is reported as incomplete rather than counted as a
  true or false negative.
- Dynamic coverage is only credited when it comes from the exact same source artifact, so
  a scan of a different revision cannot raise recall.
- Evaluation is read-only over scan state: it consumes stored reports and never re-runs a
  detector.
