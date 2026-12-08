# 单元套件

`中文` · [English](README.md) · 上级：[plans_v2](../README_zh.md)

逐模块行为，除临时目录外无 I/O。检测语义正是在这里被固定：哪种形态命中、哪个近反例不得命中、哪种不确定性必须保持未解决。

## 内容

| 分组 | 文件 |
| --- | --- |
| 基础 | `test_m00_dependencies.py` |
| 输入与上下文 | `test_m01_asset_and_skill_context.py`、`test_m01_mcp_contexts.py`、`test_m01_resolution_and_safety.py` |
| 证据 | `test_m02_adapters_and_schema.py`、`test_m02_cluster_and_graph.py`、`test_m02_fusion.py` |
| Skill 静态 | `test_m03_scan_regex_ast.py`、`test_m03_taint.py`、`test_m03_yara_dependency_context.py` |
| Skill 门控 | `test_m04_baseline_confidence.py`、`test_m04_hardblocks.py`、`test_m04_scoring_mitigation.py` |
| MCP 静态 | `test_m05_ast_taint.py`、`test_m05_framework_regex.py`、`test_m05_protocol_endpoint_shell.py`、`test_m05_yara_protocol_candidates.py` |
| MCP 动态 | `test_m06_authorization_enumeration.py`、`test_m06_cases_oracle.py`、`test_m06_execution_drift.py`、`test_m06_http_transport.py` |
| MCP 门控 | `test_m07_aggregation_scoring.py`、`test_m07_hardblocks.py`、`test_m07_policy_monitoring.py` |
| 治理 | `test_m08_metrics_release.py`、`test_m08_registry_workflow.py`、`test_skill_runtime_rule_data.py` |
| 平台 | `test_m09_reporting_gate.py`、`test_m09_storage_security.py`、`test_m09_tasks_api.py`、`test_source_symbol_reporting.py` |
| 发布 | `test_m10_integration_security.py`、`test_m10_metrics_release.py` |
| 横切 | `test_intent_assessment.py`、`test_dynamic_injection_assessment.py`、`test_tool_hijack_and_shell_reporting.py` |

## 说明

- 每个硬阻断、规则族与处置都配有明确的正例、反例与近反例；缺少这些的规则不能发布。
- 测试断言轨迹取值，而不只是最终结论，因此“公式错了但结果碰巧正确”依然会失败。
- 确定性通过同一输入运行两次并比较序列化输出进行验证。
