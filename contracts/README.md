# Versioned contracts

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Public data contracts shared by the detection core, the pipeline, and the platform API.
Contracts are versioned by directory (`v1/`) so a consumer can keep importing a frozen
shape while a newer revision is developed next to it.

The primitive types (`ContractModel`, the enums, `JsonValue`, `UtcDatetime`, `Confidence`)
are imported by nearly every module; the record models are the cross-service shapes
published for consumers outside this repository.

## Contents

| Path | Purpose |
| --- | --- |
| [`v1/`](v1/README.md) | Version 1 asset, finding, and detection-layer contracts |

## Rules

- A contract directory is immutable once published: corrections ship as a new version
  directory, not as an edit in place.
- Contracts carry data only. They contain no detection logic, no I/O, and no enforcement.
- The detection pipeline's internal contracts live in
  [`security_pipeline/common/contracts/`](../security_pipeline/common/contracts/README.md);
  this tree holds the shapes that cross a service boundary.
