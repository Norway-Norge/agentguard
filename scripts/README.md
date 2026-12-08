# Maintenance scripts

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Repository hygiene checks that are run by maintainers rather than by the test suite. They
are small, read-only, and fail closed so they can be wired into CI or a pre-push hook.

## Contents

| File | Purpose |
| --- | --- |
| `audit_plans_v2_runtime_hardcoding.py` | Fails when pipeline runtime code contains target-specific identities or machine-local absolute paths |

## Usage

```bash
python scripts/audit_plans_v2_runtime_hardcoding.py
```

## Notes

- Scripts here must not import optional third-party packages: they run before dependencies
  are installed.
- A non-zero exit status means the repository violates its own rule; the message names the
  file and line.
- Benchmark runners and evaluation harnesses live in [`tools/`](../tools/README.md), not
  here.
