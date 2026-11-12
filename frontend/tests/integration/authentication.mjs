// Opt-in real API acceptance, launched only by scripts/demo/frontend_auth.py.
// No traces, screenshots, video, stored browser profile, or raw exception reports.
import { chromium, expect } from '@playwright/test'
import { spawn } from 'node:child_process'
import { cleanup } from './cleanup.mjs'

let input = ''
for await (const chunk of process.stdin) input += chunk
const accounts = JSON.parse(input)
const frontend = spawn(process.execPath, ['tests/https-test-server.mjs'], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true })
let browser
let stage = 'HTTPS startup'
const require = condition => { if (!condition) throw new Error('Synthetic authentication acceptance assertion failed') }
try {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Synthetic HTTPS startup timed out')), 15_000)
    frontend.once('message', message => { clearTimeout(timeout); if (message.ready) resolve(); else reject(new Error('Invalid startup acknowledgement')) })
    frontend.once('exit', () => { clearTimeout(timeout); reject(new Error('Synthetic HTTPS startup failed')) })
  })
  stage = 'browser startup'
  browser = await chromium.launch({ channel: process.env.CI ? undefined : 'chrome' })
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  const paths = []
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/')) paths.push(new URL(request.url()).pathname) })
  const login = async (account, password = account.password) => {
    await page.getByLabel('Username', { exact: true }).fill(account.username)
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  }
  await page.goto('https://127.0.0.1:5173/cases')
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(paths.length === 0)
  stage = 'real Basic challenge'
  // Real 401 includes the backend's unmodified WWW-Authenticate Basic challenge.
  await login(accounts[1], 'synthetic-incorrect-password')
  await expect(page.getByRole('alert')).toHaveText('Sign-in failed. Check your credentials and try again.')
  stage = 'identity and CSRF bootstrap'
  await login(accounts[1])
  await expect(page.locator('.identity-summary')).toHaveText(`${accounts[1].username} · ${accounts[1].role}`)
  const cookies = await context.cookies()
  stage = 'secure cookie attributes'
  require(cookies.length === 1 && cookies[0].name === 'JSESSIONID' && cookies[0].secure && cookies[0].httpOnly && cookies[0].sameSite === 'Strict')
  require(await page.evaluate(() => globalThis.document.cookie === '' && localStorage.length === 0 && sessionStorage.length === 0))
  const session = cookies[0].value
  stage = 'CSRF session renewal'
  // Simulate loss/expiry of the CSRF session while Basic credentials remain in memory.
  await context.clearCookies()
  require(await page.evaluate(async () => {
    const { authentication } = await import('/src/auth/client.ts')
    const data = await authentication.request('/api/auth/csrf')
    return data.headerName === 'X-CSRF-TOKEN' && typeof data.token === 'string' && data.token.length > 0
  }))
  require((await context.cookies())[0].value !== session)
  stage = 'local sign-out'
  await page.getByRole('button', { name: 'Local sign-out', exact: true }).click()
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(await page.evaluate(async () => {
    const { authentication } = await import('/src/auth/client.ts')
    try { await authentication.request('/api/auth/me'); return false } catch { return true }
  }))
  await login(accounts[0])
  stage = 'account switch'
  await expect(page.locator('.identity-summary')).toHaveText(`${accounts[0].username} · ${accounts[0].role}`)
  const beforeRefresh = paths.length
  stage = 'refresh'
  await page.reload()
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(paths.length === beforeRefresh)
  require(paths.every(path => path === '/api/auth/me' || path === '/api/auth/csrf'))
  await context.close()
} catch {
  console.error(`Real browser authentication acceptance failed at ${stage}; no raw diagnostics emitted.`)
  process.exitCode = 1
} finally {
  accounts.forEach(account => { account.password = '' })
  try { await cleanup({ browser, frontend }) } catch {
    console.error('Browser/frontend cleanup could not be confirmed.')
    process.exitCode = 1
  }
}
