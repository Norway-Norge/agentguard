# M04 Skill risk scoring and installation Gate

`English` · [中文](README_zh.md)

This package consumes M02 findings, root-cause clusters, and attack paths. It applies exact
baselines before scoring, calculates the V1.1 confidence formulas, performs constrained
optional LLM fusion, scores each independent root-cause chain across six evidence-backed
dimensions, validates sink/label-specific mitigations, checks HB-01 through HB-06, and
returns a deterministic `SkillRiskDecision`.

The implementation contains no analyzer reliability coefficient `a_i`. Analyzer identity is
used only for independent evidence counting and explanation. Hard Block always takes
precedence over score and ordinary baseline acceptance.
