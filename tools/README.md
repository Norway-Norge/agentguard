# Tools

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

Operator-facing utilities: benchmark runners, corpus evaluations, and distribution
verification. Each script is a standalone `python tools/<name>.py` entry point that prints
a summary and exits non-zero on failure.

## Contents

| File | Purpose |
| --- | --- |
| `asset_profile.py` | Read-only asset classification used by the detection runners (`classify_path`, `classify_zip_bytes`) |
| `run_skilltrustbench.py` | Runs focused SkillTrustBench checks with optional governed LLM review |
| `run_mcp_config_contract_benchmark.py` | Generates and runs the frozen public MCP Config contract benchmark, including reproducibility verification |
| `run_phylax_mcp.py` | Evaluates AgentGuard against the public Phylax MCP-server corpus track |
| `run_phylax_mcp_static_dynamic.py` | Runs the Phylax MCP track through the static Gate and Docker dynamic detection |
| `run_dvmcp_static_dynamic.py` | Runs all Damn Vulnerable MCP Server challenges through static and dynamic detection |
| `verify_distribution.py` | Fail-closed checks on the extracted detection-core boundary and packaged assets |

## Notes

- Tools consume the same public API as any other client; they do not import private
  pipeline internals.
- Datasets are never bundled: every benchmark runner requires a path to external data.
- Benchmark artifacts are written outside version control (`benchmarks/` is ignored).
