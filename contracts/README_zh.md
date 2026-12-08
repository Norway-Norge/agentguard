# 版本化合约

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

检测核心、检测流水线与平台 API 共享的公共数据合约。合约按目录版本化（`v1/`），因此调用方可以继续导入已冻结的结构，同时在同一层级开发下一个版本。

基础类型（`ContractModel`、各枚举、`JsonValue`、`UtcDatetime`、`Confidence`）几乎被每个模块导入；记录模型则是发布给仓库外部消费方的跨服务结构。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`v1/`](v1/README_zh.md) | 版本 1 的资产、发现与检测层合约 |

## 约定

- 合约目录一旦发布即不可变：修正以新版本目录发布，而不是就地修改。
- 合约只承载数据，不包含检测逻辑、不执行 I/O、不做任何强制判定。
- 检测流水线内部使用的合约位于 [`security_pipeline/common/contracts/`](../security_pipeline/common/contracts/README_zh.md)；本目录只放跨服务边界的数据结构。
