# 合约 v1

`中文` · [English](README.md) · 上级：[contracts](../README_zh.md)

第一个发布的合约版本：描述已注册 Agent、资产、资产关系、检测层与决策行为的枚举和模型，以及用于枚举本版本公共类型的注册表。

## 内容

| 文件 | 用途 |
| --- | --- |
| `base.py` | 共享基础：`SCHEMA_VERSION`（1.1.0）、`ContractModel`、`JsonValue`、`Confidence`、`UtcDatetime`、`NonNegativeInt`/`NonNegativeFloat` |
| `enums.py` | 14 个枚举：`AssetType`、`AgentConnectionMode`、`DetectionLayer`、`DecisionAction`、`Severity`、`FindingStatus`、`FindingVerification`、`ReachabilityStatus`、`PolicyStage`、`PolicyState`、`SensitiveDataClass`、`TaintLabel`、`SourceTrust`、`ModelDecisionInfluence` |
| `models.py` | 18 个记录模型：`AgentScope`、`AttributeSource`、`AgentRegistration`、`StackFrame`、`Asset`、`AssetRelation`、`AgentSecurityEvent`、`AgentEventEnvelope`、`ComponentFingerprint`、`ComponentTrafficObservation`、`ComponentDetection`、`Signal`、`Decision`、`Finding`、`PolicyTestCase`、`Policy`、`Evidence`、`ModelUsage` |
| `registry.py` | `CONTRACT_TYPES`：14 个载荷类型，便于消费方枚举本版本 |
| `__init__.py` | 重新导出本版本的公共接口 |

## 说明

- 模型是冻结的：合约一经构造即不可变，任何一层都无法修改拿到手的记录。
- 未知字段是*忽略*而不是拒绝（`extra="ignore"`）；生产方不能假定旧消费方会看到自己新增的字段。
- `schema_version` 必须是 `MAJOR.MINOR.PATCH`，且主版本必须为 `1`；`2.x` 的生产方在构造时即失败，而不是被静默接受。
- 时间戳必须带时区并归一化为 UTC；`Confidence` 限定在 `0.0..1.0`。
- 业务不变量写在代码里而不只是文档里：作用域在 `agent_ids` 与 `deployment_wide` 中二选一；`last_seen` 不得早于 `first_seen`；关系两端不得相同；schema 1.1+ 的事件必须带 `evidence_hash`；`component.session` 事件必须带 `component_session_id`；`Decision` 的信号必须与其 agent/trace/event 一致且其模型用量引用被完整保留；`REWRITE`、`QUARANTINE`、`KILL_SWITCH` 需要策略签名与授权引用；`ModelUsage` 必须引用 job 或 trace。
- 枚举均为字符串（`StrEnum`），可直接通过 JSON 与数据库往返，无需额外编解码。
