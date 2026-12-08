# Frontend source

`English` · [中文](README_zh.md) · Parent: [testfrontend](../README.md)

The Vue 3 application source: one root component, a typed API client, shared TypeScript
contracts that mirror the backend report, and the stylesheet. Components live in
[`components/`](components/README.md).

## Contents

| File | Purpose |
| --- | --- |
| `App.vue` | Root component: layout, scan submission flow, task polling, and report rendering |
| `api.ts` | Typed client for every backend route, including uploads and authorization creation |
| `types.ts` | TypeScript mirrors of the backend contracts (report, finding, taint path, Gate, evidence) |
| `main.ts` | Application bootstrap |
| `styles.css` | Global stylesheet |
| `env.d.ts` | Vite environment typing |

## Notes

- `types.ts` mirrors the backend contracts deliberately: a field that the backend does not
  produce must not appear here, and a rendering decision never invents a value the API omitted.
- `api.ts` surfaces backend errors with their status and message; the UI shows the reason
  instead of a generic failure.
- No score, recommendation, or Gate decision is computed in TypeScript — the values are read
  from the report.
