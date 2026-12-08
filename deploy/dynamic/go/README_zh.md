# Go 检查镜像

`中文` · [English](README.md) · 上级：[dynamic](../README_zh.md)

基于 `golang:1.25-bookworm`，唯一职责是把 `proc_listeners.go` 编译为静态的 `proc-listeners` 二进制，用于在容器内检查监听端口。

## 内容

| 文件 | 用途 |
| --- | --- |
| `Dockerfile` | 以 `CGO_ENABLED=0` 构建 `/opt/agentguard/proc-listeners`，随后切换到 `10001:10001` |
| `proc_listeners.go` | 读取 `/proc`，在不依赖外部工具的情况下上报监听的 TCP/UDP 端点 |

## 约定

- 二进制静态链接，必要时可复制到其他镜像中。
- 只读取 `/proc`，自身不打开套接字、不 attach 进程。
- `GOTOOLCHAIN=local` 保证构建与固定 Go 版本一致、可复现。
