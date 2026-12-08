# MCP 模块

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

流水线的 MCP 一侧，以及无需运行时的离线检测器：静态源码分析、授权门控的动态检测、风险聚合，以及配置/会话扫描。

## 内容

| 路径 | 模块 | 职责 |
| --- | --- | --- |
| [`frameworks/`](frameworks/README_zh.md) | M05 支撑 | Python、TypeScript、Go 与包装器的注册适配 |
| [`source_detection/`](source_detection/README_zh.md) | M05 | 静态源码检测与动态候选规划 |
| [`dynamic_detection/`](dynamic_detection/README_zh.md) | M06 | 授权远程执行与 Oracle 判定 |
| [`risk_gate/`](risk_gate/README_zh.md) | M07 | MCP 评分、连接门控与监控策略 |
| `offline_detection.py` | 离线 | 针对 MCP 配置与已捕获会话的确定性检测 |

## 说明

- 这里的模块中，只有 `offline_detection.py` 不需要源码树：它分析配置文件与录制的会话，且从不联系服务器。
- 静态源码检测产出 `execute=false` 的候选；只有 M06 可以执行。
- 四个子模块都通过 M02 的 `Finding` 合约上报，因此 MCP 与 Skill 证据共用同一张图。
