# 工具

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

面向使用者的工具集：基准运行器、语料评测与分发校验。每个脚本都是独立的 `python tools/<name>.py` 入口，打印汇总结果并在失败时以非零状态退出。

## 内容

| 文件 | 用途 |
| --- | --- |
| `asset_profile.py` | 检测运行器使用的只读资产分类（`classify_path`、`classify_zip_bytes`） |
| `run_skilltrustbench.py` | 运行聚焦的 SkillTrustBench 检查，可选接入受治理的 LLM 审核 |
| `run_mcp_config_contract_benchmark.py` | 生成并运行冻结的 MCP Config 契约基准，含可复现性校验 |
| `run_phylax_mcp.py` | 在公开 Phylax MCP 服务器语料上评测 AgentGuard |
| `run_phylax_mcp_static_dynamic.py` | 将 Phylax MCP 语料跑通静态门控与 Docker 动态检测 |
| `run_dvmcp_static_dynamic.py` | 将 Damn Vulnerable MCP Server 全部挑战跑通静态与动态检测 |
| `verify_distribution.py` | 对抽取后的检测核心边界与打包资产做失败即报错的校验 |

## 约定

- 工具与其他客户端一样使用公共 API，不导入流水线私有实现。
- 数据集一律不入库：每个基准运行器都需要外部数据路径。
- 基准产物写在版本控制之外（`benchmarks/` 已被忽略）。
