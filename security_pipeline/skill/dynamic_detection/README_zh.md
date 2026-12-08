# Skill 动态验证

`中文` · [English](README.md) · 上级：[skill](../README_zh.md)

面向含代码与纯指令 Skill 的授权门控动态验证。对纯指令 Skill，它在合成工具上运行*固定循环*的 Agent Harness；对含代码 Skill，它运行有界的 Docker 探针。两者都产出证据，由独立 oracle 判定。

## 内容

| 文件 | 用途 |
| --- | --- |
| `models.py` | 合约：`SkillExecutionMode`、`SkillCandidateKind`、`SkillProofMode`、`HumanDelegatedCommandContract` |
| `application.py` | `SkillDynamicApplication`：面向 API 的授权服务 |
| `worker.py` | `SkillDynamicWorker`：独立任务工作进程 |
| `candidates.py` | 从已持久化静态证据构建 `build_skill_dynamic_candidates` |
| `preflight.py` | `SkillDynamicPreflightService`：无副作用的预检 |
| `action_contract.py` | `build_skill_action_contract`：从不可信文本推导最小运行时动作 |
| `scenario_planner.py` | `SkillScenarioPlanner`：面向行为的场景规划 |
| `agent_runner.py` | `ControlledAgentRunner`：面向纯指令 Skill 的固定循环 Harness |
| `model_gateway.py` | 原生函数调用模型边界（`HttpAgentModelGateway`、`FakeAgentModelGateway`） |
| `tool_broker.py` | `SyntheticToolBroker`：内存内工具，Agent 文本永不进入宿主执行 |
| `runtime_policy.py` | `SkillRuntimePolicy`：合成工具的失败即关闭决策 |
| `bindings.py` | 把语义资源与目的地绑定到任务级 fixture |
| `taint_registry.py` | `SkillTaintRegistry`：任务级污点信封与变换谱系 |
| `causality.py` | 对 Harness 观测做控制/处置因果归因 |
| `code_probe.py` | 面向含代码入口的仅 Docker 执行 |
| `command_impact.py` | 在一次性 Mini Lab 中的确定性命令影响模拟 |
| `feasibility.py` | 可行性探测，与行为证据保持分离 |
| `oracle.py` | `SkillCompositeOracle`：独立判定 |
| `assessment.py` | 对静态证明与 Docker 审核证据执行 `build_unified_assessment` |
| `verdict.py` | 仅依据已持久化执行证据执行 `evaluate_dynamic_verdict` |
| `redecision.py` | 依据独立动态证据做单调的门控再决策 |

## 约定

- 没有绑定确切目标与威胁画像的授权，什么都不运行。
- Agent 的工具是合成的：Harness 中不存在文件、网络或 shell 访问，模型文本也从不被委派给宿主。
- 拒绝执行或无视合约从不等于“安全”；只有不存在受污点的受控汇点才算。
- 再决策是单调的：动态证据可以提升结论，但不能悄悄解除硬阻断。
