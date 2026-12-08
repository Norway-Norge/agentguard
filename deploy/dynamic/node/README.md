# Node dynamic image

`English` · [中文](README_zh.md) · Parent: [dynamic](../README.md)

`node:22-alpine` based image for Node MCP servers and Node Skills. It ships only the
observer loader and the observer implementation, and runs as the stock `node` user.

## What ships in the image

| Path in image | Source | Purpose |
| --- | --- | --- |
| `/opt/agentguard/skill_observer.sh` | `probe/skill_observer.sh` | Loader that injects the observer into the target process |
| `/opt/agentguard/skill_oracle_node.cjs` | `probe/skill_oracle_node.cjs` | Records file, process, network, and child-process events |

## Rules

- The image installs no npm dependency: the target's own `package.json` is installed at run
  time in the task container, never here.
- The observer reports events; it never blocks or rewrites target behaviour.
- The loader falls back to a plain exec when the observer cannot attach, and that fallback
  is recorded as reduced evidence rather than as a clean run.
