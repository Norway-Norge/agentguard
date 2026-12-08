# 测试

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

断言产品行为的全部内容：共享结构的合约测试、逐模块单元测试、在真实 HTTP API 上跑通真实流水线的集成测试，以及决定能否发布的 M00–M10 验收套件。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`plans_v2/`](plans_v2/README_zh.md) | M00–M10 的合约、单元、集成与验收套件及共享辅助函数 |
| [`plans_v2_plus/`](plans_v2_plus/README_zh.md) | Plans-v2-Plus 行为：Skill/MCP 动态执行、语义与命令图、治理 |
| [`fixtures/`](fixtures/README_zh.md) | 扫描器测试使用的最小 Skill 与 MCP 目标 |
| `test_core_boundaries.py` | 导入边界、外部规则包完整性与分发包内容 |
| `test_static_smoke.py` | 一个隔离 Skill 与一个隔离 MCP 服务跑通静态流水线 |
| `test_docker_runtime.py` | MCP stdio 探针与命令图的加固容器运行 |
| `test_standalone_api.py` | 独立 API 暴露健康检查与 plans-v2 路由 |
| `test_asset_risk_evaluation.py` | 评测指标与“证据不完整”规则 |
| `test_run_phylax_mcp.py` | Phylax 语料用例上的工具与处理函数归因 |

## 说明

- 这里的测试就是规格：README 中没有任何测试覆盖的主张视为未证明。
- 依赖 Docker 的测试仅在运行时确实不可用时跳过，且跳过会被上报；它们绝不静默通过。
- fixture 刻意保持极小且抽象——仓库中不提交任何真实恶意样本。
