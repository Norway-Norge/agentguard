# 测试 fixture

`中文` · [English](README.md) · 上级：[tests](../README_zh.md)

扫描器测试所针对的最小目标：一个 Skill 与一个 MCP 服务。它们刻意保持很小，因此失败指向扫描器而不是样本。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`skill/`](skill/README_zh.md) | 单个 `SKILL.md` 清单 |
| [`mcp/`](mcp/README_zh.md) | 单工具的 MCP 服务 |

## 说明

- 不提交任何真实恶意内容。需要恶意*形态*时，在测试体内自行合成，fixture 保持良性。
- fixture 必须能在无网络环境下分析，因此测试不依赖注册表可用。
- 新增 fixture 必须伴随需要它的测试；未被使用的 fixture 会被删除。
