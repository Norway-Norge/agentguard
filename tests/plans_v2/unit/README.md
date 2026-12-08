# Unit suites

`English` · [中文](README_zh.md) · Parent: [plans_v2](../README.md)

Per-module behaviour with no I/O beyond a temporary directory. These tests are where the
detection semantics are actually pinned: which shape matches, which near-negative must not,
and which uncertainty must stay unresolved.

## Contents

| Group | Files |
| --- | --- |
| Foundation | `test_m00_dependencies.py` |
| Input and context | `test_m01_asset_and_skill_context.py`, `test_m01_mcp_contexts.py`, `test_m01_resolution_and_safety.py` |
| Evidence | `test_m02_adapters_and_schema.py`, `test_m02_cluster_and_graph.py`, `test_m02_fusion.py` |
| Skill static | `test_m03_scan_regex_ast.py`, `test_m03_taint.py`, `test_m03_yara_dependency_context.py` |
| Skill Gate | `test_m04_baseline_confidence.py`, `test_m04_hardblocks.py`, `test_m04_scoring_mitigation.py` |
| MCP static | `test_m05_ast_taint.py`, `test_m05_framework_regex.py`, `test_m05_protocol_endpoint_shell.py`, `test_m05_yara_protocol_candidates.py` |
| MCP dynamic | `test_m06_authorization_enumeration.py`, `test_m06_cases_oracle.py`, `test_m06_execution_drift.py`, `test_m06_http_transport.py` |
| MCP Gate | `test_m07_aggregation_scoring.py`, `test_m07_hardblocks.py`, `test_m07_policy_monitoring.py` |
| Governance | `test_m08_metrics_release.py`, `test_m08_registry_workflow.py`, `test_skill_runtime_rule_data.py` |
| Platform | `test_m09_reporting_gate.py`, `test_m09_storage_security.py`, `test_m09_tasks_api.py`, `test_source_symbol_reporting.py` |
| Release | `test_m10_integration_security.py`, `test_m10_metrics_release.py` |
| Cross-cutting | `test_intent_assessment.py`, `test_dynamic_injection_assessment.py`, `test_tool_hijack_and_shell_reporting.py` |

## Notes

- Each hard block, rule family, and treatment has an explicit positive, negative, and
  near-negative case; a rule without them cannot be released.
- Tests assert on trace values, not only on the final verdict, so a coincidentally correct
  score with the wrong formula still fails.
- Determinism is tested by running the same input twice and comparing serialized output.
