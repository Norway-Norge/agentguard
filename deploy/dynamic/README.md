# Dynamic sandbox images

`English` · [中文](README_zh.md) · Parent: [deploy](../README.md)

The image family used by the dynamic runtime: language runtimes for the target, plus the
scanner-owned probes that observe it from inside the container. Each subdirectory builds
one image and ships only the files that image needs.

## Contents

| Path | Purpose |
| --- | --- |
| [`python/`](python/README.md) | Python 3.12 image with the HTTP probe, stdio adapter, sink server, and inert command shims |
| [`node/`](node/README.md) | Node 22 image with the Node observer and its loader shell script |
| [`go/`](go/README.md) | Go image that compiles the `proc-listeners` inspection binary |
| [`probe/`](probe/README.md) | Probe sources and observer scripts copied into the images |
| [`sink/`](sink/README.md) | Minimal controlled HTTP sink used to detect outbound exfiltration |

## Rules

- Images are built with the `io.agentguard.*` labels, which the runtime records as image
  identity so evidence can be tied to an exact probe bundle version.
- Probes write to scanner-owned paths under `/opt/agentguard`; the target's own files stay
  untouched.
- No image contains credentials, model keys, or target identifiers.
