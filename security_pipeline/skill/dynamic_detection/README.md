# Skill dynamic validation

`English` · [中文](README_zh.md) · Parent: [skill](../README.md)

Authorization-gated dynamic validation for code-bearing and instruction-only Skills. For
instruction-only Skills it runs a *fixed-loop* agent harness against synthetic tools; for code
Skills it runs a bounded Docker probe. Both produce evidence, and an independent oracle decides.

## Contents

| File | Purpose |
| --- | --- |
| `models.py` | Contracts: `SkillExecutionMode`, `SkillCandidateKind`, `SkillProofMode`, `HumanDelegatedCommandContract` |
| `application.py` | `SkillDynamicApplication` — the API-facing authorization service |
| `worker.py` | `SkillDynamicWorker` — the independent job worker |
| `candidates.py` | `build_skill_dynamic_candidates` from persisted static evidence |
| `preflight.py` | `SkillDynamicPreflightService` — side-effect-free preflight |
| `action_contract.py` | `build_skill_action_contract` — minimal runtime actions from untrusted prose |
| `scenario_planner.py` | `SkillScenarioPlanner` — behaviour-oriented scenarios |
| `agent_runner.py` | `ControlledAgentRunner` — fixed-loop harness for instruction-only Skills |
| `model_gateway.py` | Native-function-calling model boundary (`HttpAgentModelGateway`, `FakeAgentModelGateway`) |
| `tool_broker.py` | `SyntheticToolBroker` — in-memory tools; agent text never reaches host execution |
| `runtime_policy.py` | `SkillRuntimePolicy` — fail-closed decisions for synthetic tools |
| `bindings.py` | Binds semantic resources and destinations to task-scoped fixtures |
| `taint_registry.py` | `SkillTaintRegistry` — task-scoped taint envelopes and transform lineage |
| `causality.py` | Control/treatment causal attribution for harness observations |
| `code_probe.py` | Docker-only execution for code-bearing entrypoints |
| `command_impact.py` | Deterministic command-impact simulation in a disposable Mini Lab |
| `feasibility.py` | Feasibility probe, kept separate from behaviour evidence |
| `oracle.py` | `SkillCompositeOracle` — independent adjudication |
| `assessment.py` | `build_unified_assessment` over static proof and Docker review evidence |
| `verdict.py` | `evaluate_dynamic_verdict` from persisted execution evidence only |
| `redecision.py` | Monotonic Gate re-decision from independent dynamic evidence |

## Rules

- Nothing runs without an authorization bound to the exact target and threat profile.
- The agent's tools are synthetic: no file, network, or shell access exists in the harness,
  and model text is never delegated to the host.
- A refusal or an ignored contract is never "safe"; only absence of a tainted controlled sink
  is.
- Re-decision is monotonic: dynamic evidence may raise a verdict, and may not silently lower
  a hard block.
