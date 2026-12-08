# Go inspection image

`English` · [中文](README_zh.md) · Parent: [dynamic](../README.md)

`golang:1.25-bookworm` image whose only job is to compile `proc_listeners.go` into the
static `proc-listeners` binary used to inspect listening sockets from inside a container.

## Contents

| File | Purpose |
| --- | --- |
| `Dockerfile` | Builds `/opt/agentguard/proc-listeners` with `CGO_ENABLED=0`, then drops to `10001:10001` |
| `proc_listeners.go` | Reads `/proc` and reports listening TCP/UDP endpoints without external tools |

## Rules

- The binary is statically linked so it can be copied into other images if needed.
- It reads `/proc` only; it does not open sockets itself and does not attach to processes.
- `GOTOOLCHAIN=local` keeps the build reproducible against the pinned Go version.
