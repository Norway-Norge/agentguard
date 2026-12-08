# Plans-v2 test suites

`English` · [中文](README_zh.md) · Parent: [tests](../README.md)

The M00–M10 suites, organised by what they assert rather than by module: contracts pin the
shared shapes, unit tests pin one module's behaviour, integration tests run the real API, and
acceptance tests decide release.

## Contents

| Path | Suites |
| --- | --- |
| [`contract/`](contract/README.md) | `test_m00`–`test_m10` — public contract shapes and invariants |
| [`unit/`](unit/README.md) | Per-module behaviour, including the runtime rule-data loader |
| [`integration/`](integration/README.md) | Real HTTP API over the real detector stack (upload and remote pipelines) |
| [`acceptance/`](acceptance/README.md) | `test_m00`–`test_m10` — milestone acceptance and release evidence |
| `conftest.py` | `skill_source` and `mcp_source` fixtures |
| `m02_helpers.py` … `m10_helpers.py` | Builders for each module's inputs and expected outputs |

## Notes

- Helpers construct valid contracts; a test that needs an *invalid* value builds it
  explicitly, so the failure mode stays visible.
- Each suite runs without network access; the integration tests use an in-process client.
- M00 tests assert that an unimplemented module is reported as unimplemented — scaffolding is
  never counted as delivery.
