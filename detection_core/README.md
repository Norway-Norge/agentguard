# Detection core

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

The standalone delivery surface of the detection engine: a FastAPI application, a command
line interface, and a stable facade over the Skill and MCP detectors. This package is what
an integration imports when it wants scanning without the full platform.

## Contents

| File | Purpose |
| --- | --- |
| `__init__.py` | Stable public facade: scanning entry points and the objects callers may rely on |
| `api.py` | Standalone FastAPI app (`DetectionApiRuntime`, `build_detection_api`, `create_app`, `run`) |
| `cli.py` | Command line entry point for local scans and report export |
| [`evaluation/`](evaluation/README.md) | Asset-level benchmark evaluation and report export |

## Boundaries

- The API layer validates and delegates; it does not reimplement detection or scoring.
- The CLI and the API share the same facade, so a scan behaves identically from either.
- Configuration comes from environment variables resolved by [`config.py`](../config.py),
  all prefixed `AGENTGUARD_`; nothing target-specific is hard-coded here.

## Running

```bash
python -m agentshield.agentguard.detection_core.api     # HTTP API on 127.0.0.1:8081
python -m agentshield.agentguard.detection_core.cli --help
```
