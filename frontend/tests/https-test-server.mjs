// Ephemeral self-signed certificate for synthetic automated tests only.
// Interactive development must use a locally trusted certificate instead.
import { execFileSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, unlinkSync, rmdirSync } from 'node:fs'
import { resolve, join } from 'node:path'
import { createServer } from 'vite'

const parent = resolve('../tmp')
mkdirSync(parent, { recursive: true })
const directory = mkdtempSync(join(parent, 'frontend-tls-test-'))
const cert = join(directory, 'certificate.pem')
const key = join(directory, 'private.key')
const windowsOpenSsl = 'C:/Program Files/Git/usr/bin/openssl.exe'
const openssl = process.platform === 'win32' && existsSync(windowsOpenSsl) ? windowsOpenSsl : 'openssl'
try {
  execFileSync(openssl, ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key,
    '-out', cert, '-days', '1', '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'], { stdio: 'ignore' })
  process.env.VAULT_DEV_TLS_CERT = cert
  process.env.VAULT_DEV_TLS_KEY = key
  const server = await createServer()
  await server.listen()
  process.send?.({ ready: true })
  const stop = async () => { await server.close(); process.exit(0) }
  process.on('SIGTERM', stop)
  process.on('SIGINT', stop)
  process.on('message', message => { if (message?.shutdown === true) void stop() })
} catch {
  process.exitCode = 1
  console.error('Synthetic HTTPS test server could not start; check OpenSSL and port availability.')
}
process.on('exit', () => {
  for (const path of [cert, key]) { if (existsSync(path)) unlinkSync(path) }
  rmdirSync(directory)
})
