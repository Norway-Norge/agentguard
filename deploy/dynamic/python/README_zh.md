# Python 动态镜像

`中文` · [English](README.md) · 上级：[dynamic](../README_zh.md)

基于 `python:3.12-slim`，承载全部 Python 侧探针。它是 Skill 代码探针、MCP stdio 服务、ASGI 服务以及命令影响 Mini Lab 的默认镜像。

## 镜像内容

| 镜像内路径 | 来源 | 用途 |
| --- | --- | --- |
| `/opt/agentguard/sink_server.py` | `sink/sink_server.py` | 用于外发证据的受控 HTTP sink |
| `/opt/agentguard/http_probe.py` | `probe/http_probe.py` | 有界的 MCP Legacy SSE / Streamable HTTP 探针 |
| `/opt/agentguard/fastmcp_stdio_adapter.py` | `probe/fastmcp_stdio_adapter.py` | 扫描器可控的 stdio 适配器 |
| `/opt/agentguard/asgi_launcher.py`、`asgi_introspector.py` | `probe/` | 在隔离环境中启动并识别单个 ASGI 可调用对象 |
| `/opt/agentguard/oracle/skill_oracle.py`、`sitecustomize.py` | `probe/` | 通过 `sitecustomize` 注入的事件观察器 |
| `/opt/agentguard/skill_observer.sh` | `probe/` | 安装观察器的 shell 入口 |
| `/opt/agentguard/command_impact_runner.py` | `probe/` | 可信的命令图监督器 |
| `/opt/agentguard/fakebin/{curl,wget,sh,bash,base64,controlled-sink}` | `probe/fake_command_tool.py` | 惰性命令替身，权限 `0555` |

## 约定

- 仅额外安装 `uvicorn`（版本固定），镜像保持小而可预测。
- `fakebin` 替身是惰性的：只记录意图，不访问网络、不触碰宿主。
- 镜像以 `10001:10001` 运行；探针对目标用户可读可执行，但不可写。
- 包标签（`command-impact-fakes-2.1.0`、`mcp-http-probe-1.1.0`）属于证据身份的一部分，探针行为变更时必须同步修改。
