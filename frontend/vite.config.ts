import { fileURLToPath } from 'node:url'
import { readFileSync } from 'node:fs'
import { defineConfig, type Plugin, type ViteDevServer } from 'vite'
import react from '@vitejs/plugin-react'
import { isAllowedBackendRequest } from './config/proxy-policy'
import { isAllowedLocalRequest } from './config/local-boundary'

const root = fileURLToPath(new URL('.', import.meta.url))
const proxy = {
  '^/api(?:/|$)': { target: 'http://127.0.0.1:8080', changeOrigin: false, ws: false },
  '^/actuator/health(?:\\?|$)': { target: 'http://127.0.0.1:8080', changeOrigin: false, ws: false },
}

function localBoundary(): Plugin {
  const install = (server: ViteDevServer, port: number) => {
    const allowed = (host: string | undefined, origin: string | undefined) =>
      isAllowedLocalRequest(host, origin, port, Boolean(server.config.server.https))
    server.middlewares.use((request, response, next) => {
      if (!allowed(request.headers.host ?? request.headers[':authority'] as string | undefined, request.headers.origin)) {
        response.writeHead(403, { 'Cache-Control': 'no-store' }); response.end(); return
      }
      next()
    })
    server.httpServer?.prependListener('upgrade', (request, socket) => {
      if (!allowed(request.headers.host, request.headers.origin)) socket.destroy()
    })
  }
  return {
    name: 'strict-loopback-origin-boundary',
    configureServer(server) { install(server, 5173) },
    configurePreviewServer(server) {
      server.middlewares.use((request, response, next) => {
        if (!isAllowedLocalRequest(request.headers.host, request.headers.origin, 4173, false)) {
          response.writeHead(403, { 'Cache-Control': 'no-store' }); response.end(); return
        }
        next()
      })
    },
  }
}

export default defineConfig(({ command, isPreview }) => {
  const cert = process.env.VAULT_DEV_TLS_CERT
  const key = process.env.VAULT_DEV_TLS_KEY
  if (command === 'serve' && !isPreview && Boolean(cert) !== Boolean(key)) throw new Error('Both local TLS certificate paths are required')
  const https = command === 'serve' && !isPreview && cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : undefined
  return {
  plugins: [localBoundary(), react(), {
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
    https,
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
  }
})
