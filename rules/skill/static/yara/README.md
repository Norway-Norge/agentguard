# Skill YARA signatures

`English` · [中文](README_zh.md) · Parent: [static](../README.md)

Family-level signatures for Skill packages. YARA's job is deliberately narrow: it confirms
that several independent indicators co-occur in one bounded region, and nothing more.

## Contents

| File | Purpose |
| --- | --- |
| `supply_chain.yar` | Signature source: supply-chain implementation families as atom groups |
| `metadata.yaml` | Governed `S-YARA-*` metadata with the matching rule IDs and test list |
| `runtime.json` | Compiled composite rules (atom sets) used by the analyzer at scan time |

## Notes

- A single atom cannot trigger a critical severity; the compiler enforces the minimum group
  count.
- Signatures never claim a taint flow. A YARA finding is family evidence that fusion may use
  to corroborate a path found elsewhere.
- The `.yar` source, its metadata entry, and `runtime.json` are validated as one unit, so a
  rule that exists in only one of the three fails the load.
