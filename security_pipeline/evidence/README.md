# M02 implementation map

`English` · [中文](README_zh.md)

This directory implements
`docs/superpowers/plans-v2/02_统一Finding与证据聚类/统一Finding与证据聚类_实施方案_V1.1.md`.

| Plan step | Implementation |
|---|---|
| Step 1 unified Finding | `models.py`, `enums.py`, `adapters.py` |
| Step 2 evidence normalization | `adapters.py` |
| Step 3 deterministic clustering | `cluster.py` |
| Step 4 graph and attack paths | `graph.py` |
| Step 5 static/dynamic fusion | `fusion.py` |
| Step 6 scoring/audit output | `cluster.py`, `service.py` |

`EvidenceService` is the façade for normalization, dynamic fusion, clustering,
graph construction, and report-safe serialization. M02 does not calculate final
risk scores or make installation/access decisions.
