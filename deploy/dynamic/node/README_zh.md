# Node 动态镜像

`中文` · [English](README.md) · 上级：[dynamic](../README_zh.md)

基于 `node:22-alpine`，用于 Node MCP 服务与 Node Skill。镜像只包含观察器加载脚本与观察器实现，以镜像自带的 `node` 用户运行。

## 镜像内容

| 镜像内路径 | 来源 | 用途 |
| --- | --- | --- |
| `/opt/agentguard/skill_observer.sh` | `probe/skill_observer.sh` | 把观察器注入目标进程的加载脚本 |
| `/opt/agentguard/skill_oracle_node.cjs` | `probe/skill_oracle_node.cjs` | 记录文件、进程、网络与子进程事件 |

## 约定

- 镜像不安装任何 npm 依赖：目标自身的 `package.json` 在任务容器运行时安装，绝不在此处安装。
- 观察器只上报事件，不阻止也不改写目标行为。
- 观察器无法附着时加载脚本退化为直接 exec，该退化会被记录为证据减少，而不是被当作干净运行。
