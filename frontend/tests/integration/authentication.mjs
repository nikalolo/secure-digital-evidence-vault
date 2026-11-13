// Opt-in real API acceptance, launched only by scripts/demo/frontend_auth.py.
// No traces, screenshots, video, stored browser profile, or raw exception reports.
import { chromium, expect } from '@playwright/test'
import { execFileSync, spawn } from 'node:child_process'
import { cleanup } from './cleanup.mjs'

let input = ''
for await (const chunk of process.stdin) input += chunk
const fixture = JSON.parse(input)
const { accounts, case: investigation, missingId, container } = fixture
const frontend = spawn(process.execPath, ['tests/https-test-server.mjs'], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true })
let browser
let stage = 'HTTPS startup'
// Bound standalone Playwright actions too (they have no test-runner deadline).
// Python's existing ownership scope verifies fallback cleanup on forced exit.
const deadline = setTimeout(() => {
  console.error(`Real browser authentication acceptance failed at ${stage}; no raw diagnostics emitted.`)
  process.exit(1)
}, 90_000)
deadline.unref()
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
  page.setDefaultTimeout(10_000)
  page.setDefaultNavigationTimeout(15_000)
  // Observe and cancel any native HTTP-auth interaction so a regression fails
  // instead of hanging unattended. Successful acceptance requires zero events.
  const protocol = await context.newCDPSession(page)
  let nativeChallenges = 0
  let monitorFailed = false
  protocol.on('Fetch.requestPaused', event => {
    void protocol.send('Fetch.continueRequest', { requestId: event.requestId }).catch(() => { monitorFailed = true })
  })
  protocol.on('Fetch.authRequired', event => {
    nativeChallenges++
    void protocol.send('Fetch.continueWithAuth', { requestId: event.requestId,
      authChallengeResponse: { response: 'CancelAuth' } }).catch(() => { monitorFailed = true })
  })
  const paths = []
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/')) paths.push(new URL(request.url()).pathname) })
  const login = async (account, password = account.password) => {
    await page.getByLabel('Username', { exact: true }).fill(account.username)
    await page.getByLabel('Password', { exact: true }).fill(password)
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    if (password === account.password) {
      await expect(page.locator('.identity-summary')).toHaveText(`${account.username} · ${account.role}`)
      await expect(page).toHaveURL('https://127.0.0.1:5173/')
      await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible()
    }
  }
  const navigate = async path => {
    await page.evaluate(path => { globalThis.history.pushState(null, '', path); globalThis.dispatchEvent(new Event('popstate')) }, path)
  }
  const signOut = async () => {
    await page.getByRole('button', { name: 'Local sign-out', exact: true }).click()
    await expect(page).toHaveURL('https://127.0.0.1:5173/login')
    await expect(page.getByText(investigation.title, { exact: true })).toHaveCount(0)
    await expect(page.getByText(investigation.description, { exact: true })).toHaveCount(0)
  }
  const read = async (path, expected) => {
    const response = page.waitForResponse(response => new URL(response.url()).pathname === `/api${path}`)
    await navigate(path)
    const result = await response
    require(result.status() === expected)
    require((await result.headerValue('cache-control'))?.includes('no-store'))
    return result
  }
  const denialBody = async (path, account) => {
    // The application deliberately does not consume error bodies. Inspect the
    // real response separately, without depending on that discarded Fetch body.
    const response = await context.request.get(`https://127.0.0.1:5173/api${path}`, {
      headers: { Authorization: `Basic ${Buffer.from(`${account.username}:${account.password}`).toString('base64')}` },
      timeout: 10_000, maxRedirects: 0,
    })
    require(response.status() === 404)
    const body = await response.text()
    await response.dispose()
    return body
  }
  const validateCase = data => {
    require(Object.keys(data).sort().join(',') === 'createdAt,createdBy,description,id,responsibleInvestigator,title')
    require(Object.values(data).every(value => typeof value === 'string'))
    require(['id', 'createdBy', 'responsibleInvestigator'].every(field => /^[0-9a-f-]{36}$/.test(data[field])))
    require(Number.isFinite(Date.parse(data.createdAt)))
    require(Object.keys(investigation).every(field => data[field] === investigation[field]))
  }
  const setInvestigatorActive = active => {
    // Operator-only fixture mutation in this run's disposable container, never
    // a new application endpoint or a change to backend authorization rules.
    require(/^[0-9a-f]{64}$/.test(container))
    const changed = execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1',
      '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], {
      input: `WITH changed AS (UPDATE vault.user_identity SET active=${active ? 'true' : 'false'} WHERE username='synthetic-investigator' RETURNING id) SELECT count(*) FROM changed;`,
      encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 10_000,
    }).trim()
    require(changed === '1')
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
  stage = 'case discovery'
  const listed = await (await read('/cases', 200)).json()
  require(Array.isArray(listed) && listed.length === 1)
  validateCase(listed[0])
  await expect(page.getByRole('link', { name: investigation.title, exact: true })).toBeVisible()
  stage = 'case details'
  const casePath = `/cases/${investigation.id}`
  validateCase(await (await read(casePath, 200)).json())
  await expect(page.getByRole('region', { name: investigation.title })).toContainText(investigation.description)
  stage = 'case missing 404'
  await read(`/cases/${missingId}`, 404)
  stage = 'case missing 404 body'
  const missing = await denialBody(`/cases/${missingId}`, accounts[1])
  await expect(page.getByRole('alert')).toContainText('This case is unavailable or you do not have access.')
  await signOut()
  stage = 'case nonmember sign-in'
  await login(accounts[0])
  stage = 'case nonmember list'
  require((await (await read('/cases', 200)).json()).length === 0)
  stage = 'case nonmember 404'
  await read(casePath, 404)
  stage = 'case nonmember 404 body'
  const inaccessible = await denialBody(casePath, accounts[0])
  stage = 'case hidden 404'
  for (const body of [missing, inaccessible]) {
    require(![investigation.title, investigation.description, investigation.createdBy].some(value => body.includes(value)))
  }
  await expect(page.getByRole('alert')).toContainText('This case is unavailable or you do not have access.')
  await signOut()
  await login(accounts[1])
  stage = 'case stale response'
  let release
  let observed
  const pending = new Promise(resolve => { release = resolve })
  const upstreamReady = new Promise(resolve => { observed = resolve })
  const held = []
  const holdCase = route => {
    const task = (async () => {
      const response = await route.fetch()
      require(response.status() === 200)
      validateCase(await response.json())
      observed()
      await pending
      // Sign-out aborts the browser request; still attempt delivery of the real
      // response after the next account is displayed to exercise late work.
      await route.fulfill({ response }).catch(() => {})
    })()
    held.push(task)
    return task
  }
  await page.route(`**/api${casePath}`, holdCase)
  await navigate(casePath)
  let holdTimer
  try {
    await Promise.race([upstreamReady, new Promise((_, reject) => {
      holdTimer = setTimeout(() => reject(new Error('Real case response was not observed')), 15_000)
    })])
  } finally { clearTimeout(holdTimer) }
  await signOut()
  await login(accounts[0])
  await read('/cases', 200)
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  release()
  await Promise.all(held)
  await page.unroute(`**/api${casePath}`, holdCase)
  await expect(page.getByText(investigation.title, { exact: true })).toHaveCount(0)
  await expect(page.locator('.identity-summary')).toHaveText(`${accounts[0].username} · ${accounts[0].role}`)
  await signOut()
  await login(accounts[1])
  stage = 'case authentication challenge'
  await protocol.send('Fetch.enable', { handleAuthRequests: true,
    patterns: [{ urlPattern: 'https://127.0.0.1:5173/api/cases*' }] })
  setInvestigatorActive(false)
  const denied = await read('/cases', 401)
  require(await denied.headerValue('www-authenticate') === 'Basic realm="Realm"')
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  await expect(page.locator('.identity-summary')).toHaveCount(0)
  stage = 'case native authentication challenge'
  require(nativeChallenges === 0)
  stage = 'case authentication monitor'
  require(!monitorFailed)
  await protocol.send('Fetch.disable')
  setInvestigatorActive(true)
  await login(accounts[0])
  await read('/cases', 200)
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  await signOut()
  await login(accounts[1])
  validateCase(await (await read(casePath, 200)).json())
  stage = 'local sign-out'
  await signOut()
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
  require(paths.every(path => ['/api/auth/me', '/api/auth/csrf', '/api/cases', `/api${casePath}`, `/api/cases/${missingId}`].includes(path)))
  await context.close()
} catch {
  console.error(`Real browser authentication acceptance failed at ${stage}; no raw diagnostics emitted.`)
  process.exitCode = 1
} finally {
  clearTimeout(deadline)
  accounts.forEach(account => { account.password = '' })
  try { await cleanup({ browser, frontend }) } catch {
    console.error('Browser/frontend cleanup could not be confirmed.')
    process.exitCode = 1
  }
}
