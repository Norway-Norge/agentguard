# Controlled HTTP sink

`English` · [中文](README_zh.md) · Parent: [dynamic](../README.md)

A single-file HTTP server that acts as the only reachable destination during an authorized
exfiltration test. It records what a target tries to send, without a real upstream to leak
to.

## Contents

| File | Purpose |
| --- | --- |
| `sink_server.py` | `Handler` plus a minimal server loop; runs only on an internal per-job network |

## Rules

- Listens on the job network only. It is not published to the host and has no route to the
  internet.
- Records request line, headers (redacted), and a bounded body digest rather than the raw
  payload, so evidence cannot itself become a data store.
- Started for exactly one job and removed with the job's network.
