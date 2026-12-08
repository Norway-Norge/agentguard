# MCP 动态运行时

`中文` · [English](README.md) · 上级：[security_pipeline](../README_zh.md)

面向 MCP 动态测试的本地授权门控执行器：静态扫描之后调度任务、准备容器、运行有界探针、通过独立 Oracle 判定结果，并把证据合并回决策。这里的每个环节都假定目标不可信、授权必须显式。

## 内容

| 文件 | 用途 |
| --- | --- |
| `application.py` | `DynamicMcpApplication`：静态之后的调度与查询服务 |
| `worker.py` | `DynamicMcpWorker`：领取并执行任务的独立 Docker 工作进程 |
| `probe.py` | 确定性 stdio 探针；目标输出绝不控制探针流程 |
| `entrypoint.py` | 解析结构化 MCP 入口与保守的传输证据 |
| `sandbox.py` | 加固的 Docker 命令构造（不做 shell 插值） |
| `dependencies.py` | 仅容器内、失败即关闭的依赖准备与导入闭包 |
| `capabilities.py` | 针对 Docker 与运行时的只读能力探测 |
| `state_machine.py` | 纯函数式、失败即关闭的任务状态迁移 |
| `storage.py` | SQLite 持久化与原子任务领取 |
| `policy.py` | 感知参数的运行时策略（生产执法与授权扫描） |
| `oracle.py` | `CompositeOracle`：对目标外部观测的独立判定 |
| `injection_assessment.py` | 对指令式 MCP 工具输出的受治理判定 |
| `canary.py` | 用于数据流证明的任务级合成密钥 |
| `redecision.py` | 把确定的运行时证据合并进最终决策 |
| `artifacts.py` | 按内容寻址的证据存储 |
| `process_lock.py` | 跨平台锁，保证每台主机只跑一个工作进程 |
| `cli.py` | 工作进程的命令行入口 |

## 约定

- 没有绑定确切目标、哈希、画像与时间窗口的授权，任何任务都不会运行。
- 探针确定性且有界：超时、超大帧与协议错误都是诊断结果，绝不是通过。
- 动态发现需要独立 Oracle 的观测；目标自称成功什么也证明不了。
- 获得允许的执行之后总会尝试回滚与清理，清理失败是显式的终态。
