# 平台 REST API（M09）

`中文` · [English](README.md) · 上级：[platform](../README_zh.md)

HTTP 边界：严格的请求合约，以及一个先校验身份与权限、再转发所有检测、评分、存储与报告调用的路由。本目录没有检测器、没有评分公式，也没有 SQL。

## 内容

| 文件 | 用途 |
| --- | --- |
| `schemas.py` | `SourceInput`、`StaticScanRequest`、`RemoteScanRequest`、`SkillDynamicAuthorizationRequest`、`SkillBatchScanItem`、`SkillBatchScanResponse` |
| `router.py` | `create_router`、`current_actor`：扫描、任务、报告、发现、门控、证据与授权的 `/api/v1` 路由 |

## 说明

- 请求在开始工作之前即被拒绝：未授权的远程目标永远进不了队列，静态任务也不能携带动态授权引用。
- 身份通过 `X-Actor` / `X-Roles` 传递；路由解析角色，但应用层会再检查一次，因为路由可能被其他宿主应用挂载。
- 上传路由接受包含 `file`、`target_hash`、`rule_version`、`scoring_version` 的 multipart 表单，哈希在校验通过后才进入暂存。
