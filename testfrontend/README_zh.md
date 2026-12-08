# AgentGuard plans-v2 检测实验室（前端）

`中文` · [English](README.md) · 上级：[AgentGuard](../README_zh.md)

这是一个独立于现有管理端的 Vue 3 测试前端。它不在浏览器中生成检测结论，所有评分、安装/连接建议、Finding、污点链、Hard Block 理由和计算轨迹都来自 plans-v2 后端报告。

## 启动

先在项目根目录启动 AgentGuard 后端（默认 `127.0.0.1:8081`），然后：

```powershell
cd AGENTGUARD/testfrontend
npm install
npm run dev
```

访问 `http://127.0.0.1:5174`。开发服务器会把 `/api` 和 `/health` 代理到项目根目录 `.env` 中 `AGENTGUARD_API_PORT` 指定的后端（当前默认 `http://127.0.0.1:8081`）。也可以复制 `.env.example` 为 `.env.local`，通过 `VITE_AGENTGUARD_API_BASE` 指定其他后端地址。

生产构建：

```powershell
npm run check
```

## 对接的后端接口

已有 plans-v2 公共接口：

- `POST /api/v1/scan/skill`
- `POST /api/v1/scan/mcp/source`
- `POST /api/v1/scan/mcp/remote`
- `POST /api/v1/authorizations/remote`（`admin` 创建短期动态测试授权）
- `GET /api/v1/tasks/{task_id}`
- `GET /api/v1/tasks/{task_id}/report?format=json`
- `GET /api/v1/tasks/{task_id}/findings`
- `GET /api/v1/tasks/{task_id}/gate`
- `GET /api/v1/tasks/{task_id}/dynamic-evidence`

浏览器上传使用以下 multipart 入口：

- `POST /api/v1/scan/skill/upload`
- `POST /api/v1/scan/mcp/source/upload`

表单字段为 `file`、`target_hash`、`rule_version` 和 `scoring_version`。其中 `target_hash` 是浏览器对原始上传文件计算的 SHA-256。上传入口应把文件保存到受控暂存区，再转换为现有的 `archive-ref://` 输入引用；不得让静态分析器直接访问用户源目录。当前 plans-v2 后端已提供这些上传入口；若服务未重启到最新代码，页面会显示 API 连接或路由错误。

外部源码链接必须同时提供后端已验证的内容 SHA-256。页面不会用 URL 字符串摘要冒充源码摘要。MCP 远程检测还必须提供后端预注册、与目标和威胁配置严格绑定的授权 ID。内置动态执行器当前只开放无凭据的 Streamable HTTP；需要认证 Header 的目标会 fail-closed，必须先接入部署侧 Secret Resolver，Header 明文不会进入本系统。

## 页面覆盖的功能点

- Skill 本地文件或外部 HTTPS 源码链接提交
- MCP 源码文件、外部源码链接或授权远程 Server 提交
- 异步任务状态轮询与失败原因
- 0–100 风险分、风险级别、安装/连接建议和 Gate 结论
- Finding 严重度、引擎、位置、可信度、可达性、证据与缓解措施
- `TaintPathContract` Source → Transform/Guard/Sanitizer → Sink 可视化
- 恶意目标的 Hard Block 编码、具体理由、关联 Finding/Call
- M01–M09 检测过程、参与引擎、原始计算轨迹和 MCP 动态证据
- 规则包、评分配置、目标摘要和 LLM 参与情况
- 原始 JSON 报告查看与导出

身份通过 plans-v2 现有的 `X-Actor` 和 `X-Roles` Header 传递，可在右上角设置中调整。页面不会收集远程 MCP 的明文 Token、Cookie 或 API Key。
