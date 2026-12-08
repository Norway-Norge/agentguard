# 动态安全验收

`中文` · [English](README.md) · 上级：[acceptance](../README_zh.md)

确认动态执行未越权的发布检查：工作进程隔离、模板执行隔离，以及每个实际使用的模板都具备 Canary 与回滚。

## 内容

| 文件 | 用途 |
| --- | --- |
| `checks.py` | `dynamic_template_check`、`queue_isolation_check` |

## 说明

- 缺少隔离、合成 canary 或回滚的模板即使所有检测指标都通过，也是发布阻断项。
- 队列隔离以结构方式校验：静态与动态工作进程不得共享队列、权限集或数据库写入权。
- 这些检查只读配置与证据，从不启动容器。
