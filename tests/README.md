# Tests

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Everything that asserts the product's behaviour: contract tests for the shared shapes,
unit tests per module, integration tests that run a real pipeline over a real HTTP API, and
the M00–M10 acceptance suites that decide whether a release is possible.

## Contents

| Path | Purpose |
| --- | --- |
| [`plans_v2/`](plans_v2/README.md) | M00–M10 contract, unit, integration, and acceptance suites with shared helpers |
| [`plans_v2_plus/`](plans_v2_plus/README.md) | Plans-v2-Plus behaviour: dynamic Skill/MCP execution, semantic and command graphs, governance |
| [`fixtures/`](fixtures/README.md) | Minimal Skill and MCP targets used by the scanner tests |
| `test_core_boundaries.py` | Import boundaries, external rule-bundle completeness, distribution contents |
| `test_static_smoke.py` | One isolated Skill and one isolated MCP server through the static pipeline |
| `test_docker_runtime.py` | Hardened container runs for the MCP stdio probe and the command graph |
| `test_standalone_api.py` | The standalone API exposes health and plans-v2 routes |
| `test_asset_risk_evaluation.py` | Evaluation metrics and the "incomplete evidence" rules |
| `test_run_phylax_mcp.py` | Tool and handler attribution on the Phylax corpus case |

## Notes

- Tests are the specification here: a claim in a README that no test exercises is treated as
  unproven.
- Docker-dependent tests skip only when the runtime is genuinely unavailable, and the skip is
  reported; they never silently pass.
- Fixtures are deliberately tiny and abstract — no real malicious sample is committed.
