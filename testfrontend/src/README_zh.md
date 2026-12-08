# 前端源码

`中文` · [English](README.md) · 上级：[testfrontend](../README_zh.md)

Vue 3 应用源码：一个根组件、一个带类型的 API 客户端、对接后端报告的共享 TypeScript 合约，以及样式表。组件位于 [`components/`](components/README_zh.md)。

## 内容

| 文件 | 用途 |
| --- | --- |
| `App.vue` | 根组件：布局、扫描提交流程、任务轮询与报告渲染 |
| `api.ts` | 覆盖所有后端路由的带类型客户端，包含上传与授权创建 |
| `types.ts` | 后端合约的 TypeScript 映射（报告、发现、污点路径、门控、证据） |
| `main.ts` | 应用引导 |
| `styles.css` | 全局样式 |
| `env.d.ts` | Vite 环境类型声明 |

## 说明

- `types.ts` 刻意镜像后端合约：后端不产出的字段不得出现在这里，渲染逻辑也绝不凭空补值。
- `api.ts` 会带上后端错误的状态码与消息，界面展示具体原因而不是笼统失败。
- 评分、建议与门控结论均不在 TypeScript 中计算，全部从报告读取。
