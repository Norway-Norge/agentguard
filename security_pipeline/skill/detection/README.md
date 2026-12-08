# M03 Skill static detection

`English` · [中文](README_zh.md)

This package implements the M03 boundary:

Independent static rule resources are under `rules/skill/static/` at the
repository root. Some detector patterns and logic are still defined in code.

- `planner.py` builds the read-only scan surface and entry/reachability context from M01.
- `regex_engine.py`, `ast_engine.py`, `taint_engine.py`, and `yara_engine.py` keep
  recall, syntax confirmation, data-flow proof, and combination-signature duties separate.
- `dependency_engine.py` checks exact vulnerability records, pinning, package-name
  similarity, automatic install scripts, external artifact integrity, and permission drift.
- `context.py` calibrates documentation/test/example evidence and creates advisory-only
  semantic review packets.
- `service.py` isolates analyzer failures, records versions/timing/skip reasons, converts
  every result to the M02 `Finding` contract, and hands findings to M02 clustering.

Target files are only decoded as text or parsed into syntax trees. This module never imports,
sources, spawns, or otherwise executes target Skill code and never computes a risk score or
installation Gate decision.
