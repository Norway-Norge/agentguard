# 离线 MCP 配置策略

`中文` · [English](README.md) · 上级：[mcp](../README_zh.md)

离线 MCP 分析背后的数据：哪些 JSON 键承载服务、哪些启动器与参数意味着代码执行、哪些环境变量名属于敏感、哪些命令片段在执行之前就已是危险信号。

## 内容

| 文件 | 用途 |
| --- | --- |
| `deterministic.yaml` | `server_keys`、`shell_launchers`、`shell_flags`、`dynamic_eval_flags`、`network_commands`、`package_runners`、`trusted_mcp_packages`、`sensitive_env_names`、`dangerous_fragments`，以及输入上限 `max_bytes` |

## 说明

- 策略即数据：新增启动器或敏感变量名属于规则变更，需升版本，而不是改代码。
- `trusted_mcp_packages` 只抑制“未知包”信号，绝不抑制命令片段或编码载荷。
- `max_bytes` 限制输入规模，避免超大配置演变成拒绝服务。
