# 检测核心

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

检测引擎的独立交付面：FastAPI 应用、命令行入口，以及覆盖 Skill 与 MCP 检测器的稳定门面。当集成方只需要扫描能力而无需整套平台时，导入的就是这个包。

## 内容

| 文件 | 用途 |
| --- | --- |
| `__init__.py` | 稳定公共门面：扫描入口与调用方可依赖的对象 |
| `api.py` | 独立 FastAPI 应用（`DetectionApiRuntime`、`build_detection_api`、`create_app`、`run`） |
| `cli.py` | 本地扫描与报告导出的命令行入口 |
| [`evaluation/`](evaluation/README_zh.md) | 资产级基准评测与报告导出 |

## 边界

- API 层只做校验与转发，不重新实现检测或评分。
- CLI 与 API 共用同一门面，因此同一扫描在两种入口下行为一致。
- 配置来自 [`config.py`](../config.py) 解析的环境变量，统一使用 `AGENTGUARD_` 前缀，这里不硬编码任何目标相关信息。

## 运行

```bash
python -m agentshield.agentguard.detection_core.api     # HTTP API，默认 127.0.0.1:8081
python -m agentshield.agentguard.detection_core.cli --help
```
