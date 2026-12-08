# 动态沙箱镜像

`中文` · [English](README.md) · 上级：[deploy](../README_zh.md)

动态运行时使用的镜像族：面向目标语言的运行时，以及从容器内部观察该目标的扫描器自有探针。每个子目录构建一个镜像，只包含该镜像需要的文件。

## 内容

| 路径 | 用途 |
| --- | --- |
| [`python/`](python/README_zh.md) | Python 3.12 镜像，含 HTTP 探针、stdio 适配器、sink 服务与惰性命令替身 |
| [`node/`](node/README_zh.md) | Node 22 镜像，含 Node 观察器及其加载脚本 |
| [`go/`](go/README_zh.md) | Go 镜像，编译 `proc-listeners` 检查二进制 |
| [`probe/`](probe/README_zh.md) | 复制进镜像的探针源码与观察器脚本 |
| [`sink/`](sink/README_zh.md) | 用于发现外发数据的最小受控 HTTP sink |

## 约定

- 镜像带有 `io.agentguard.*` 标签，运行时会将其记录为镜像身份，以便把证据绑定到确切的探针包版本。
- 探针只写 `/opt/agentguard` 下的扫描器自有路径，目标自身文件保持不动。
- 任何镜像都不含凭据、模型密钥或目标标识。
