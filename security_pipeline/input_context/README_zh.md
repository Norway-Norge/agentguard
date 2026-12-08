# M01 实现映射

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

本目录实现 `docs/superpowers/plans-v2/01_统一输入与上下文建模/统一输入与上下文建模_实施方案_V1.1.md`。

| 计划步骤 | 实现 |
|---|---|
| 步骤 1 输入解析 | `resolver.py`、`hashing.py`、`models.py` |
| 步骤 2 安全隔离 | `safety.py`、`errors.py` |
| 步骤 3 资产清单 | `inventory.py` |
| 步骤 4 Skill 上下文 | `skill.py`、`capabilities.py` |
| 步骤 5 MCP 源码上下文 | `mcp_source.py`、`capabilities.py` |
| 步骤 6 MCP 远程上下文 | `remote.py` |
| 统一门面 | `service.py` |

本模块只解析并建模上下文。它不判定恶意行为、不计算风险，也不连接远程 MCP 服务。

## 关键文件

| 文件 | 职责 |
| --- | --- |
| `safety.py` | 输入隔离、归档解压与根目录受限的路径访问（拒绝 zip slip、绝对路径与符号链接） |
| `hashing.py` | 与文件顺序和临时路径无关的稳定逻辑内容哈希 |
| `inventory.py` | 稳定的文件、依赖、端点、角色与入口清单 |
| `skill_normalization.py` | 对显式标明的非规范 Skill 输入做确定性归一化 |
