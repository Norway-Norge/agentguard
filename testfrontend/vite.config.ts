import { defineConfig, loadEnv } from 'vite'
import { fileURLToPath } from 'node:url'
import vue from '@vitejs/plugin-vue'

export default defineConfig(({ mode }) => {
  const frontendEnv = loadEnv(mode, process.cwd(), '')
  const projectRoot = fileURLToPath(new URL('..', import.meta.url))
  const backendEnv = loadEnv(mode, projectRoot, '')
  const proxyTarget =
    frontendEnv.VITE_AGENTGUARD_PROXY_TARGET ||
    `http://127.0.0.1:${backendEnv.AGENTGUARD_API_PORT || '8081'}`

  return {
    base: './',
    plugins: [vue()],
    server: {
      port: 5174,
      proxy: {
        '/api': proxyTarget,
        '/health': proxyTarget,
      },
    },
  }
})
