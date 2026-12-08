# 供应链增益

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

Skill 与 MCP 流水线共用的目标无关依赖解析：同一套注册表接口、同一组状态、同一个坐标模型，使两族以相同方式描述依赖。

## 内容

| 文件 | 用途 |
| --- | --- |
| `registry.py` | `RegistryCoordinate`、`RegistryEntry`、`RegistryResolution`、`RegistryLookupStatus`、`RegistryResolver`、`RegistryScanner` |

## 说明

- 查询结果带状态（`resolved`、`not_found`、`unavailable` 等），因此查询失败绝不会被误当作依赖干净。
- 本模块只解析元数据，从不下载或执行包。
- 提供方是可插拔的，因此两条流水线可以共享该增益而不必共享同一个目标模型。
