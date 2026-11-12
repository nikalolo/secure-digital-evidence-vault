import { fileURLToPath } from 'node:url'
import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { isAllowedBackendRequest } from './config/proxy-policy'

const root = fileURLToPath(new URL('.', import.meta.url))
const proxy = {
  '^/api(?:/|$)': { target: 'http://127.0.0.1:8080', changeOrigin: false, ws: false },
  '^/actuator/health(?:\\?|$)': { target: 'http://127.0.0.1:8080', changeOrigin: false, ws: false },
}

export default defineConfig({
  plugins: [react(), {
    name: 'foundation-read-only-proxy-boundary',
    configureServer(server) {
      server.middlewares.use((request, response, next) => {
        if (/^\/(?:api|actuator)(?:\/|\?|$)/.test(request.url ?? '') &&
            !isAllowedBackendRequest(request.method, request.url)) {
          response.writeHead(404, { 'Cache-Control': 'no-store' })
          response.end()
          return
        }
        next()
      })
    },
  }],
  server: {
    host: '127.0.0.1', port: 5173, strictPort: true,
    allowedHosts: ['127.0.0.1'], cors: false,
    fs: { strict: true, allow: [root] },
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' },
    proxy,
  },
  preview: {
    host: '127.0.0.1', port: 4173, strictPort: true,
    allowedHosts: ['127.0.0.1'], cors: false, proxy: {},
    headers: { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer' },
  },
  build: { sourcemap: false },
})
