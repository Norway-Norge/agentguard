# 持久化

`中文` · [English](README.md) · 上级：[platform](../README_zh.md)

一个端口、两个适配器：用于测试的内存仓储与用于部署的 SQLite 仓储。两者都必须无损往返全部 M09 合约。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`repositories/`](repositories/README_zh.md) | `PlatformRepository` 端口，以及内存与 SQLite 适配器 |
| [`migrations/`](migrations/README_zh.md) | 随包发布的 SQLite 结构迁移 |

## 说明

- 端口以合约术语书写，而非 SQL 术语：适配器不得把数据库细节泄漏到应用层。
- “无损”是被测试的：发现、污点路径、轨迹、报告、基线与哈希链审计事件必须原样往返。
- 工作进程从不直接写库；它们产出结果，由应用服务持久化。
