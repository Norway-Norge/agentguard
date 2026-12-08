# Plans-v2-Plus suites

`English` · [中文](README_zh.md) · Parent: [tests](../README.md)

Behaviour added after the M00–M10 baseline: dynamic execution of real Skill and MCP targets in
containers, the command-graph and semantic-flow layers, the LLM review contract, governance
receipts, and the frozen MCP Config benchmark.

## Contents

| File | Covers |
| --- | --- |
| `test_dynamic_skill.py` | Preflight, worker lock, candidate classification, instruction-flow classification |
| `test_dynamic_skill_action_contract.py` | Reference/negation/quotation handling, multilingual actions, typed resources |
| `test_dynamic_skill_plus.py` | Multilayer content normalization, explicit budget failure, SSRF-safe external gateway |
| `test_dynamic_skill_verdict.py` | Tainted controlled sink is malicious regardless of model text; refusal is never safe |
| `test_dynamic_mcp_mvp.py` | Discovery, evidence store, Docker cleanup and timeouts |
| `test_dynamic_mcp_docker.py` | Offline wheel resolution, ASGI handshake, real Node MCP in a hardened container |
| `test_dynamic_http_probe.py` | Response/event size caps, SSE endpoint confinement, compatibility warnings |
| `test_dynamic_transport_planning.py` | Which static shapes prove (or only hypothesise) MCP transport |
| `test_dynamic_execution_contract.py` | Import-closure inference and container dependency preparation |
| `test_command_graph.py`, `test_clickfix_docker.py` | Bounded command graphs and the real scanner shims |
| `test_contracts_semantic_cfg.py` | Multilingual semantic relations, partial evidence, defensive context |
| `test_dynamic_injection_surfaces.py` | Injection attribution to a specific MCP surface |
| `test_llm_gate_reporting.py` | Prompt contracts, error classification, immutable findings |
| `test_governance_acceptance.py` | Rule packs free of identity features; holdout receipt gates release |
| `test_mcp_config_contract_benchmark.py` | Corpus balance, byte-identical reruns, manifest hashes |
| `test_mcp_offline_detection.py`, `test_mcp_repository_upgrade.py` | Transcript/config detection, repository-scale discovery |
| `test_p17_consistency.py` | One analysis, one decision source, version pinning |
| `test_runtime_tool_policy.py` | Argument policy in production and authorized modes |
| `test_staged_mcp_detection.py` | Attention → candidate → formal promotion and demotion |

## Notes

- Docker tests skip when the runtime is unavailable, and the skip is visible; they never pass
  silently.
- Several suites are large by necessity (real container runs); they assert on persisted
  evidence, not on console output.
