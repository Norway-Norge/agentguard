# Application services (M09)

`English` · [中文](README_zh.md) · Parent: [platform](../README.md)

Task orchestration: state transitions, two isolated queues, executor dispatch, approval
validation, and the policy Gate that turns one canonical report into a CI/CD verdict.

## Contents

| File | Purpose |
| --- | --- |
| `service.py` | `ScanApplicationService`, `ScanExecutor`, `TaskNotFoundError`, `InvalidTaskTransitionError` |
| `queues.py` | `WorkerProfile`, `TaskQueue` — frozen permissions per queue |
| `gate.py` | `PolicyGate` — derives the CI/CD and connection verdict only from the canonical report |

## Notes

- Static and dynamic work never share a queue or a worker profile; the static profile has no
  network or execution permission at all.
- Transitions are explicit and validated: an illegal move raises instead of being coerced.
- The Gate reads the report and nothing else, so its verdict cannot disagree with what the
  user sees.
- Executors are injected, which keeps this layer free of detector and database imports.
