# End-to-end reproducibility

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Replay evidence for release: two runs of the same report under the same commit and rule
bundle must produce the same *semantic* digest, ignoring only generated identity and
timestamps.

## Contents

| File | Purpose |
| --- | --- |
| `reproducibility.py` | `deterministic_report_digest` and `compare_reports` |

## Notes

- The digest normalizes generated IDs and wall-clock fields, and nothing else; a change in a
  finding, score, or hard-block reason changes the digest.
- Comparison returns the differing paths, so a failed replay points at the field instead of
  just reporting "not equal".
- Reproduction is pinned to an exact commit and rule-bundle version: a "similar" run is not
  evidence.
