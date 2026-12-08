# 应用服务（M09）

`中文` · [English](README.md) · 上级：[platform](../README_zh.md)

任务编排：状态迁移、两个隔离队列、执行器分发、审批校验，以及把唯一一份规范报告转成 CI/CD 结论的策略门控。

## 内容

| 文件 | 用途 |
| --- | --- |
| `service.py` | `ScanApplicationService`、`ScanExecutor`、`TaskNotFoundError`、`InvalidTaskTransitionError` |
| `queues.py` | `WorkerProfile`、`TaskQueue`：每个队列冻结的权限 |
| `gate.py` | `PolicyGate`：只依据规范报告得出 CI/CD 与连接结论 |

## 说明

- 静态与动态工作从不共享队列或工作进程画像；静态画像完全没有网络与执行权限。
- 状态迁移是显式的并经过校验：非法迁移直接抛错，而不是被强制修正。
- 门控只读报告，因此其结论不会与用户所见不一致。
- 执行器以注入方式提供，使本层不导入检测器与数据库实现。
