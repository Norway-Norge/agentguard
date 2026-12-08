# M09 工程边界

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

`platform/` 把 M01-M08 的结果暴露为任务、持久化、报告、策略决策、审批与审计记录。

- `api/` 校验请求与权限后转发给应用服务，不含检测器与评分实现。
- `application/` 拥有任务状态、隔离的静态/动态队列、报告编排、审批校验与策略门控求值。
- `storage/` 提供仓储端口，以及无损的内存与 SQLite 适配器。SQLite 结构变更以迁移脚本形式放在 `storage/migrations/`。
- `reporting/` 由唯一的规范 `ScanReport` 派生 JSON、SARIF 与 Markdown。
- `security.py` 提供角色校验、授权引用、确定性脱敏、保留策略与哈希链审计事件。

静态工作进程没有任何网络/动态执行权限。动态工作进程使用不同队列，并持有一个绑定到确切目标 URL、目标哈希、威胁画像、有效期与允许 Header 引用的授权；两类工作进程都不直接写数据库。

## 权限矩阵

| 能力 | 所需角色 |
|---|---|
| 读取任务/报告/Finding/门控 | `report_reader`（任务状态也允许 `scan_operator`） |
| 提交 Skill/MCP 源码扫描 | `scan_operator` |
| 提交 MCP 远程扫描 | `remote_scanner` 且持有匹配的未过期授权 |
| 审批基线 | `baseline_approver` |
| 读取动态证据 | `sensitive_evidence_reader` |

`admin` 包含全部角色。报告只包含证据摘要。Authorization、Cookie、API 密钥、令牌、口令、私钥、客户端密钥与凭据在持久化之前即被脱敏。授权 ID 与密钥引用保持可审计，但被引用的取值从不进入 M09 合约。

管理前端必须只使用只读的任务/报告/Finding/门控路由。未配置认证时，应用必须绑定到可信的本地网络接口，不得暴露到不可信网络。

## 默认保留期

任务保留 90 天，报告 365 天，动态证据 30 天，哈希链审计事件 730 天。部署可以缩短这些周期，但不得在持久化之前关闭脱敏。

| 子目录 | 职责 |
| --- | --- |
| [`api/`](api/README_zh.md) | REST 路由与严格请求合约 |
| [`application/`](application/README_zh.md) | 任务编排、队列与策略门控 |
| [`storage/`](storage/README_zh.md) | 仓储端口、内存与 SQLite 适配器、迁移 |
| [`reporting/`](reporting/README_zh.md) | 规范报告与三种渲染格式 |
| [`llm/`](llm/README_zh.md) | 检测审核、处置建议与安全要点分析 |
