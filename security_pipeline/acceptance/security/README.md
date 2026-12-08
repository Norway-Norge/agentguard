# Dynamic safety acceptance

`English` · [中文](README_zh.md) · Parent: [acceptance](../README.md)

Release checks that dynamic execution stayed inside its authority: isolated workers, isolated
template execution, and the presence of Canary and rollback in every template actually used.

## Contents

| File | Purpose |
| --- | --- |
| `checks.py` | `dynamic_template_check`, `queue_isolation_check` |

## Notes

- A template without isolation, synthetic canary, and rollback is a release blocker even if
  every detection metric passes.
- Queue isolation is verified structurally: static and dynamic workers must not share a
  queue, permission set, or database writer.
- These checks read configuration and evidence; they never start a container.
