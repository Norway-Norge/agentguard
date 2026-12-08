# Skill auxiliary patterns

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

The catch-all data bank for analysis that is neither a standalone regex rule nor an AST
rule: helper capability impacts, module classifications, and the byte/flag-exact patterns
that several engines share.

## Contents

| File | Purpose |
| --- | --- |
| `patterns.json` | Pattern bank: names, flags, byte sequences, and the engine that consumes each entry |
| `policies.json` | `helper_impacts`: root cause, impact text, sink type, labels, pattern name, and required signals for automatic-helper behaviour |

## Notes

- Entries here are *supporting* evidence. A match attributes a capability; it does not by
  itself produce a scored finding.
- Patterns preserve their exact flags and byte sequences, so an entry that depends on
  case-insensitivity or a raw byte cannot silently change meaning.
- Every entry names the engine that consumes it, which keeps this file honest as the engines
  evolve.
