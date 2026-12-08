# Security key-point analysis

`English` · [中文](README_zh.md) · Parent: [llm](../README.md)

A read-only synthesis layer for the reader: it turns scan-owned evidence into a short,
structured set of security key points. It is presentation, not detection.

## Contents

| File | Purpose |
| --- | --- |
| `prompts.py` | Versioned prompt for structured Chinese security key-point summaries |
| `schemas.py` | `SecurityKeyPointsAnalysis`, `SecurityAnalysisElement`, `SecurityAnalysisStatus` |
| `service.py` | `SecurityKeyPointsAnalysisService` — bounded, read-only synthesis over evidence |

## Notes

- Every element must cite the finding or evidence identifier it came from; an uncited claim is
  rejected by the schema.
- The service never writes back into a report or a Gate decision.
- Output is Chinese by contract; the schema fixes the section names so the UI can render them
  deterministically.
