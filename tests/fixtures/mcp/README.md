# MCP fixture

`English` · [中文](README_zh.md) · Parent: [fixtures](../README.md)

A tiny MCP server exposing one tool, used to prove that discovery, binding, scanning, and
reporting work end to end without a network or a container.

## Contents

| File | Purpose |
| --- | --- |
| `server.py` | Registers a single `echo`-style tool and its handler |

## Notes

- The server is importable but never imported by the static path: registration is recovered
  from source text alone.
- It has no side effect, which is what makes the dynamic tests safe to run against it.
- It is intentionally unformatted and single-file so the binding test exercises the same
  code path a real FastMCP project would.
