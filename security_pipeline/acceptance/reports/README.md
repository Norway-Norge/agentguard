# Acceptance report rendering

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Renders the acceptance contract twice: machine-readable JSON for the pipeline, and Markdown
for a human reviewer. Both derive from one contract instance, so they cannot disagree.

## Contents

| File | Purpose |
| --- | --- |
| `reporters.py` | `render_json`, `render_markdown` |

## Notes

- The renderer never computes a verdict; it only formats what `release.py` decided.
- JSON is the canonical artifact; the Markdown view is a projection of it.
- Every metric row shows its evidence identifier, so a reader can trace a number back to the
  test that produced it.
