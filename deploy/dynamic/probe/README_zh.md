# 沙箱探针

`中文` · [English](README.md) · 上级：[dynamic](../README_zh.md)

在沙箱内运行、用于观察目标的扫描器自有程序：MCP 协议探针、ASGI 辅助脚本、Python 与 Node 事件观察器、命令影响监督器，以及惰性命令替身。它们被复制进镜像，而不是作为包安装。

## 内容

| 文件 | 用途 |
| --- | --- |
| `http_probe.py` | 有界的 MCP Legacy SSE 与 Streamable HTTP 探针，强制响应/事件大小上限 |
| `fastmcp_stdio_adapter.py` | 扫描器可控的 stdio 适配器，代探针与目标对话 |
| `asgi_launcher.py`、`asgi_introspector.py` | 加载并识别恰好一个由静态分析选定的 ASGI 可调用对象 |
| `sitecustomize.py`、`skill_oracle.py` | 在获授权入口点之前安装的 Python 事件观察器 |
| `skill_observer.sh`、`skill_oracle_node.cjs` | Node 观察器及其加载脚本 |
| `command_impact_runner.py` | 执行有界命令图的可信监督器 |
| `fake_command_tool.py` | `curl`、`wget`、`sh`、`bash`、`base64`、`controlled-sink` 的惰性替身 |

## 约定

- 目标输出绝不控制探针流程：探针负责解析、设界并作出判断。
- 每个探针都失败即关闭：超时、超大帧或协议错误都会成为已记录的诊断，而不是通过。
- 探针把结构化结果写入扫描器自有文件或 stdout，绝不写入目标目录树。
