# Reporting

`English` · [中文](README_zh.md) · Parent: [platform](../README.md)

Generates one canonical `ScanReport` and renders it as JSON, SARIF, or Markdown. Because every
format comes from the same instance, the risk conclusion cannot differ between views.

## Contents

| File | Purpose |
| --- | --- |
| `reporters.py` | `ReportGenerator` (assembles the canonical report), `ReportRenderer` (JSON / SARIF / Markdown) |
| [`schema/`](schema/README.md) | The published JSON Schema of the canonical report |

## Notes

- The report is assembled from persisted contracts only; the renderer never recomputes a
  score or a Gate decision.
- Every format carries the same finding and evidence identifiers, so a SARIF consumer and a
  Markdown reader are looking at the same objects.
- Unknown taint is rendered as explicitly unresolved — never as safe.
- A hard block always names the persisted finding or call it is based on.
