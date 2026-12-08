# Plans-v2-Plus 套件

`中文` · [English](README.md) · 上级：[tests](../README_zh.md)

M00–M10 基线之后新增的行为：容器内真实 Skill 与 MCP 目标的动态执行、命令图与语义流层、LLM 审核合约、治理回执，以及冻结的 MCP Config 基准。

## 内容

| 文件 | 覆盖内容 |
| --- | --- |
| `test_dynamic_skill.py` | 预检、工作进程锁、候选分类、指令流分类 |
| `test_dynamic_skill_action_contract.py` | 引用/否定/引号处理、多语言动作、类型化资源 |
| `test_dynamic_skill_plus.py` | 多层内容归一化、预算失败显式化、SSRF 安全的外部网关 |
| `test_dynamic_skill_verdict.py` | 受污点的受控汇点即恶意，与模型文本无关；拒绝执行从不等于安全 |
| `test_dynamic_mcp_mvp.py` | 发现、证据存储、Docker 清理与超时 |
| `test_dynamic_mcp_docker.py` | 离线 wheel 解析、ASGI 握手、加固容器内运行真实 Node MCP |
| `test_dynamic_http_probe.py` | 响应/事件大小上限、SSE 端点约束、兼容性告警 |
| `test_dynamic_transport_planning.py` | 哪些静态形态可证明（或仅能假设）MCP 传输 |
| `test_dynamic_execution_contract.py` | 导入闭包推断与容器依赖准备 |
| `test_command_graph.py`、`test_clickfix_docker.py` | 有界命令图与真实扫描器替身 |
| `test_contracts_semantic_cfg.py` | 多语言语义关系、部分证据、防御上下文 |
| `test_dynamic_injection_surfaces.py` | 注入归属到具体 MCP 表面 |
| `test_llm_gate_reporting.py` | 提示词合约、错误分类、发现不可变 |
| `test_governance_acceptance.py` | 规则包不含身份特征；holdout 回执作为发布门槛 |
| `test_mcp_config_contract_benchmark.py` | 语料均衡、重跑字节一致、清单哈希 |
| `test_mcp_offline_detection.py`、`test_mcp_repository_upgrade.py` | 会话/配置检测、仓库级发现 |
| `test_p17_consistency.py` | 一次分析、单一决策来源、版本固定 |
| `test_runtime_tool_policy.py` | 生产与授权模式下的参数策略 |
| `test_staged_mcp_detection.py` | 注意力 → 候选 → 正式的升格与降级 |

## 说明

- 运行时不可用时 Docker 测试会跳过，且跳过是可见的；它们绝不静默通过。
- 若干套件因真实容器运行而体量较大；它们断言已持久化的证据，而不是控制台输出。
