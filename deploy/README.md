# Deployment assets

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Container definitions and helper binaries that the dynamic detectors start inside a
throw-away sandbox. Nothing here is imported as Python; the images are built by the
dynamic runtime and are never part of the static analysis path.

## Contents

| Path | Purpose |
| --- | --- |
| [`dynamic/`](dynamic/README.md) | Images and in-container probes for dynamic Skill and MCP execution |

## Rules

- Every image runs as a non-root user (UID/GID `10001`) with a fixed working directory.
- Images contain scanner-owned code only. Target code is mounted or copied at run time and
  never baked into a shared layer.
- Probes may observe a target but must not become a dependency of it: a missing probe is a
  diagnostic failure, not a silent downgrade.
