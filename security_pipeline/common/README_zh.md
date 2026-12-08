# 共享基础（M00）

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

流水线冻结的架构：权威模块注册表、规范术语，以及其它所有模块都要接受校验的依赖规则。M00 只规划执行，从不运行检测器。

## 内容

| 文件 | 用途 |
| --- | --- |
| `dependencies.py` | `topological_runtime_order`、`validate_architecture`：模块注册表、归属、数据合约端点与无环运行时依赖 |
| `enums.py` | 规范术语：`ModuleId`、`TargetType`、`ImplementationStatus`、`TaintState`、`TaintStepKind`、`ProofStatus` |
| `orchestrator.py` | `PipelinePlanner`、`ArchitectureError`：规划顺序，且不执行未实现的模块 |
| [`contracts/`](contracts/README_zh.md) | 跨模块公共合约 |

## 说明

- 注册表是模块 ID 与归属的唯一事实来源；未注册的模块既无法被调度，也无法被报告。
- 依赖校验无环且失败即关闭：会导致循环的新依赖直接让步构建失败，而不是留到运行时解决。
- `ImplementationStatus` 在设计中就是诚实的——脚手架不构成实现声明。
