# AgentGuard plans-v2 detection lab (frontend)

`English` · [中文](README_zh.md) · Parent: [AgentGuard](../README.md)

A standalone Vue 3 test frontend, separate from the administration console. It generates no
detection conclusion in the browser: every score, recommendation, finding, taint path, hard
block reason, and calculation trace comes from the plans-v2 backend report.

## Running

Start the backend from the repository root (default `127.0.0.1:8081`), then:

```powershell
cd AGENTGUARD/testfrontend
npm install
npm run dev
```

Open `http://127.0.0.1:5174`. The dev server proxies `/api` and `/health` to the backend port
from the root `.env` (`AGENTGUARD_API_PORT`, default `http://127.0.0.1:8081`). Copy
`.env.example` to `.env.local` to point `VITE_AGENTGUARD_API_BASE` at another backend.

Production build check:

```powershell
npm run check
```

## Backend endpoints used

- `POST /api/v1/scan/skill`
- `POST /api/v1/scan/mcp/source`
- `POST /api/v1/scan/mcp/remote`
- `POST /api/v1/authorizations/remote` (`admin` creates a short-lived dynamic-test authorization)
- `GET /api/v1/tasks/{task_id}`
- `GET /api/v1/tasks/{task_id}/report?format=json`
- `GET /api/v1/tasks/{task_id}/findings`
- `GET /api/v1/tasks/{task_id}/gate`
- `GET /api/v1/tasks/{task_id}/dynamic-evidence`

Browser uploads use these multipart routes:

- `POST /api/v1/scan/skill/upload`
- `POST /api/v1/scan/mcp/source/upload`

The form fields are `file`, `target_hash`, `rule_version`, and `scoring_version`, where
`target_hash` is the SHA-256 the browser computed over the original upload. The upload route
must stage the file in a controlled area and convert it into an existing `archive-ref://`
input reference; static analyzers must never read the user's source directory directly. These
upload routes already exist in the backend; if the service has not been restarted on the
latest code, the page shows a connection or route error.

An external source link must also carry a backend-verified content SHA-256. The page never
presents a digest of the URL string as the source digest. MCP remote scans additionally need
an authorization ID pre-registered in the backend and bound to the exact target and threat
profile. The built-in dynamic executor currently offers only credential-free Streamable HTTP;
a target that needs authentication headers fails closed until a deployment-side secret
resolver is wired in, because plaintext header values never enter this system.

## What the page covers

- Submitting a Skill as a local file or an external HTTPS source link
- Submitting an MCP source file, an external source link, or an authorized remote server
- Asynchronous task polling and failure reasons
- 0–100 risk score, risk level, install/connect recommendation, and Gate conclusion
- Finding severity, engine, location, confidence, reachability, evidence, and mitigation
- `TaintPathContract` visualization of Source → Transform/Guard/Sanitizer → Sink
- Hard block code, concrete reason, and linked Finding/Call for malicious targets
- M01–M09 detection process, participating engines, raw calculation trace, and MCP dynamic evidence
- Rule bundle, scoring configuration, target digest, and LLM participation
- Raw JSON report inspection and export

Identity travels in the existing `X-Actor` and `X-Roles` headers and can be changed in the
settings panel at the top right. The page never collects plaintext tokens, cookies, or API
keys for a remote MCP server.
