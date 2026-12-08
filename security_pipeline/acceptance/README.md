# M10 implementation boundary

`English` · [中文](README_zh.md)

This package owns phased acceptance and release decisions. It consumes the frozen
M00 architecture, M08 rule-release evidence, and M09 reports/Gate results; it does
not reimplement analyzers, scoring, policy decisions, or rule promotion.

- `models.py` defines the versioned `AcceptanceReport` and `ReleaseDecision`.
- `module_acceptance/` aggregates M01-M09 evidence into the frozen P1-P5 order.
- `integration/` verifies architecture, report/Gate consistency, and full evidence
  traceability.
- `security/` verifies isolated dynamic workers and the isolation/Canary/rollback
  constraints of every dynamic template.
- `performance/` reuses M08's eleven measured gates and adds the required per-Tool
  dynamic call budget as the twelfth gate.
- `end_to_end/` compares semantic report digests under an exact commit and rule
  bundle version.
- `release.py` derives formal, limited, blocked, or rollback outcomes. Any Hard
  Block sample miss forbids formal release even when the aggregate recall remains
  at least 99%.
- `reports/` renders the canonical acceptance contract as JSON or Markdown.

All metric conclusions require catalogued automated evidence. Formal release is
possible only after all modules, milestones, MVP areas, security, integration,
traceability, reproducibility, and quantitative gates pass and M08 has completed
the shadow-to-canary-to-production promotion.
