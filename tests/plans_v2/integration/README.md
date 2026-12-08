# Integration suites

`English` · [中文](README_zh.md) · Parent: [plans_v2](../README.md)

End-to-end runs through the real HTTP API and the real detector stack — no fake executor, no
stubbed scoring. They are the closest thing to how the product is used.

## Contents

| File | Covers |
| --- | --- |
| `test_runtime_upload_pipeline.py` | Skill upload → detection → Gate → report; batch isolation of rejected and duplicate entries; concurrent report and Gate reads; MCP source upload through the five-engine pipeline |
| `test_runtime_remote_pipeline.py` | An admin authorization drives a real remote MCP transport and produces a report |

## Notes

- Uploads are staged through the same multipart route the frontend uses, including the
  SHA-256 check, so a regression in staging shows up here.
- The remote test uses a local transport double only for the network boundary; authorization,
  budgeting, evidence, and re-decision are the production code paths.
- Tests assert on the rendered report, not on intermediate objects, because the report is what
  a user and a CI system actually consume.
