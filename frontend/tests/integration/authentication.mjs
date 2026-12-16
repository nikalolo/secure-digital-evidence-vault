// Opt-in real API acceptance, launched only by scripts/demo/frontend_auth.py.
// No traces, screenshots, video, stored browser profile, or raw exception reports.
import { chromium, expect } from '@playwright/test'
import { execFileSync, spawn } from 'node:child_process'
import { cleanup } from './cleanup.mjs'
import { checkEvidenceDiscovery } from './evidence.mjs'
import { checkEvidenceDownload } from './download.mjs'
import { checkEvidenceVerification } from './verify.mjs'
import { checkEvidenceUpload } from './upload.mjs'
import { checkCustody } from './custody.mjs'
import { createAuthMonitor } from './auth-monitor.mjs'

let input = ''
for await (const chunk of process.stdin) input += chunk
const fixture = JSON.parse(input)
const { accounts, case: investigation, missingId, container } = fixture
const initialCaseId = investigation.id
const frontend = spawn(process.execPath, ['tests/https-test-server.mjs'], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true })
let browser
let monitor
let stage = 'HTTPS startup'
// Fixed stage names and per-stage seconds only, so slowdowns are visible.
const stageSeconds = new Map()
let stageStarted = performance.now()
const enterStage = name => {
  stageSeconds.set(stage, (stageSeconds.get(stage) ?? 0) + (performance.now() - stageStarted) / 1000)
  stage = name
  stageStarted = performance.now()
}
const reportRun = () => {
  enterStage(stage)
  for (const [name, seconds] of stageSeconds) console.error(`Stage elapsed: ${name}: ${seconds.toFixed(1)} s`)
  if (monitor) console.error(`Tolerated cancelled interceptions: ${monitor.cancelled}`)
}
// Bound standalone Playwright actions too (they have no test-runner deadline).
// Python's existing ownership scope verifies fallback cleanup on forced exit.
const deadline = setTimeout(() => {
  console.error('Acceptance deadline exceeded')
  reportRun()
  console.error(`Real browser authentication acceptance failed at ${stage}; no raw diagnostics emitted.`)
  process.exit(1)
}, 300_000)
deadline.unref()
const require = condition => { if (!condition) throw new Error('Synthetic authentication acceptance assertion failed') }
try {
  await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error('Synthetic HTTPS startup timed out')), 15_000)
    frontend.once('message', message => { clearTimeout(timeout); if (message.ready) resolve(); else reject(new Error('Invalid startup acknowledgement')) })
    frontend.once('exit', () => { clearTimeout(timeout); reject(new Error('Synthetic HTTPS startup failed')) })
  })
  enterStage('browser startup')
  browser = await chromium.launch({ channel: process.env.CI ? undefined : 'chrome' })
  const context = await browser.newContext({ ignoreHTTPSErrors: true })
  const page = await context.newPage()
  page.setDefaultTimeout(10_000)
  page.setDefaultNavigationTimeout(15_000)
  const protocol = await context.newCDPSession(page)
  let deactivateNextCreation = false
  let deactivateNextMembership = false
  monitor = createAuthMonitor(protocol, event => {
    if (deactivateNextCreation && event.request.method === 'POST' && new URL(event.request.url).pathname === '/api/cases') {
      deactivateNextCreation = false
      setInvestigatorActive(false)
    }
    if (deactivateNextMembership && event.request.method === 'POST' && new URL(event.request.url).pathname.endsWith('/memberships')) {
      deactivateNextMembership = false
      setInvestigatorActive(false)
    }
  })
  const paths = []
  let creationPosts = 0
  page.on('request', request => {
    const path = new URL(request.url()).pathname
    if (path.startsWith('/api/')) paths.push(path)
    if (path === '/api/cases' && request.method() === 'POST') creationPosts++
  })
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
  enterStage('real Basic challenge')
  // Real 401 includes the backend's unmodified WWW-Authenticate Basic challenge.
  await login(accounts[1], 'synthetic-incorrect-password')
  await expect(page.getByRole('alert')).toHaveText('Sign-in failed. Check your credentials and try again.')
  enterStage('identity and CSRF bootstrap')
  await login(accounts[1])
  await expect(page.locator('.identity-summary')).toHaveText(`${accounts[1].username} · ${accounts[1].role}`)
  const cookies = await context.cookies()
  enterStage('secure cookie attributes')
  require(cookies.length === 1 && cookies[0].name === 'JSESSIONID' && cookies[0].secure && cookies[0].httpOnly && cookies[0].sameSite === 'Strict')
  require(await page.evaluate(() => globalThis.document.cookie === '' && localStorage.length === 0 && sessionStorage.length === 0))
  const session = cookies[0].value
  enterStage('CSRF session renewal')
  // Simulate loss/expiry of the CSRF session while Basic credentials remain in memory.
  await context.clearCookies()
  require(await page.evaluate(async () => {
    const { authentication } = await import('/src/auth/client.ts')
    const data = await authentication.request('/api/auth/csrf')
    return data.headerName === 'X-CSRF-TOKEN' && typeof data.token === 'string' && data.token.length > 0
  }))
  require((await context.cookies())[0].value !== session)
  enterStage('case creation validation and CSRF')
  const basic = account => `Basic ${Buffer.from(`${account.username}:${account.password}`).toString('base64')}`
  const tokenFor = async account => {
    // Exercise browser cookie handling, including Secure/HttpOnly/Strict, rather
    // than the separate APIRequestContext cookie implementation.
    const data = await page.evaluate(async authorization => {
      const response = await fetch('/api/auth/csrf', { headers: { Authorization: authorization }, credentials: 'same-origin', cache: 'no-store', redirect: 'error' })
      if (response.status !== 200) throw new Error('CSRF bootstrap rejected')
      return response.json()
    }, basic(account))
    require(data.headerName === 'X-CSRF-TOKEN' && typeof data.token === 'string')
    return data.token
  }
  const rejectedCreation = async (account, fields, expected, token) => {
    const status = await page.evaluate(async ({ authorization, fields, token }) => {
      const response = await fetch('/api/cases', { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        headers: { Authorization: authorization, 'Content-Type': 'application/json', ...(token ? { 'X-CSRF-TOKEN': token } : {}) }, body: JSON.stringify(fields) })
      return response.status
    }, { authorization: basic(account), fields, token })
    if (status !== expected) console.error(`Creation status mismatch: expected ${expected}, received ${status}`)
    require(status === expected)
  }
  const creationFields = { title: 'Synthetic created browser case', description: 'Synthetic creation acceptance description' }
  enterStage('case creation missing CSRF')
  await rejectedCreation(accounts[1], creationFields, 403)
  enterStage('case creation invalid CSRF')
  await rejectedCreation(accounts[1], creationFields, 403, 'synthetic-invalid-token')
  enterStage('case creation field validation')
  for (const fields of [{ description: '' }, { title: 'Synthetic' }, { title: ' ', description: '' },
    { title: 'x'.repeat(201), description: '' }, { title: 'Synthetic', description: 'x'.repeat(4001) },
    { title: 'Synthetic\0', description: '' }]) await rejectedCreation(accounts[1], fields, 400, await tokenFor(accounts[1]))
  enterStage('case creation role denial')
  await rejectedCreation(accounts[0], creationFields, 403, await tokenFor(accounts[0]))
  enterStage('case creation browser CSRF denial')
  await navigate('/cases/new')
  await page.getByLabel('Title (required)', { exact: true }).fill(creationFields.title)
  await page.getByLabel('Description', { exact: true }).fill(creationFields.description)
  const invalidToken = async route => {
    const response = await route.fetch()
    require(response.status() === 200)
    await route.fulfill({ response, json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-expired-token' } })
  }
  await page.route('**/api/auth/csrf', invalidToken)
  const csrfDenied = page.waitForResponse(response => new URL(response.url()).pathname === '/api/cases' && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Create case', exact: true }).click()
  require((await csrfDenied).status() === 403)
  await expect(page.getByRole('alert')).toContainText('permission or CSRF session')
  await page.unroute('**/api/auth/csrf', invalidToken)
  enterStage('case creation browser success')
  const createdResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/cases' && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Create case', exact: true }).click()
  const created = await createdResponse
  require(created.status() === 201)
  require(JSON.stringify(created.request().postDataJSON()) === JSON.stringify(creationFields))
  const record = await created.json()
  require(record.title === creationFields.title && record.description === creationFields.description)
  require(record.createdBy === investigation.createdBy && record.responsibleInvestigator === investigation.createdBy)
  require(await created.headerValue('location') === `/api/cases/${record.id}`)
  Object.assign(investigation, record)
  validateCase(record)
  await expect(page).toHaveURL(`https://127.0.0.1:5173/cases/${record.id}`)
  await expect(page.getByRole('status').filter({ hasText: 'Case created successfully.' })).toHaveText('Case created successfully.')
  await expect(page.getByRole('region', { name: record.title })).toContainText(record.description)
  const creationCookies = await context.cookies()
  require(creationCookies.length === 1 && creationCookies[0].secure && creationCookies[0].httpOnly && creationCookies[0].sameSite === 'Strict')
  enterStage('case discovery')
  const listed = await (await read('/cases', 200)).json()
  require(Array.isArray(listed) && listed.length === 2)
  validateCase(listed.find(item => item.id === investigation.id))
  await expect(page.getByRole('link', { name: investigation.title, exact: true })).toBeVisible()
  enterStage('case details')
  const casePath = `/cases/${investigation.id}`
  validateCase(await (await read(casePath, 200)).json())
  await expect(page.getByRole('region', { name: investigation.title })).toContainText(investigation.description)
  enterStage('case missing 404')
  await read(`/cases/${missingId}`, 404)
  enterStage('case missing 404 body')
  const missing = await denialBody(`/cases/${missingId}`, accounts[1])
  await expect(page.getByRole('alert')).toContainText('This case is unavailable or you do not have access.')
  await signOut()
  enterStage('case nonmember sign-in')
  await login(accounts[0])
  enterStage('case nonmember list')
  require((await (await read('/cases', 200)).json()).length === 0)
  enterStage('case nonmember 404')
  await read(casePath, 404)
  enterStage('case nonmember 404 body')
  const inaccessible = await denialBody(casePath, accounts[0])
  enterStage('case hidden 404')
  for (const body of [missing, inaccessible]) {
    require(![investigation.title, investigation.description, investigation.createdBy].some(value => body.includes(value)))
  }
  await expect(page.getByRole('alert')).toContainText('This case is unavailable or you do not have access.')
  await signOut()
  await login(accounts[1])
  enterStage('case stale response')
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
  enterStage('case creation challenge')
  await protocol.send('Fetch.enable', { handleAuthRequests: true,
    patterns: [{ urlPattern: 'https://127.0.0.1:5173/api/*' }] })
  await navigate('/cases/new')
  await page.getByLabel('Title (required)', { exact: true }).fill('Synthetic denied creation')
  // Pause the actual POST after its real fresh-CSRF request. Reuse this CDP
  // session rather than letting Playwright routing replace its auth monitor.
  deactivateNextCreation = true
  const beforeChallengePosts = creationPosts
  const freshTokenResponse = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/csrf')
  const deniedPost = page.waitForResponse(response => new URL(response.url()).pathname === '/api/cases' && response.request().method() === 'POST')
  await page.getByRole('button', { name: 'Create case', exact: true }).click()
  const challengedPost = await deniedPost
  require(challengedPost.status() === 401)
  require(await challengedPost.headerValue('www-authenticate') === null)
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(!deactivateNextCreation)
  require(creationPosts === beforeChallengePosts + 1)
  enterStage('case creation native authentication')
  require(monitor.clean())
  // Inspect the unchanged upstream challenge separately. This synthetic,
  // disabled account cannot create, and the real CSRF token/cookie still apply.
  const csrf = await (await freshTokenResponse).json()
  const cookie = (await context.cookies()).find(cookie => cookie.name === 'JSESSIONID')
  require(cookie?.secure && cookie.httpOnly && cookie.sameSite === 'Strict')
  const upstreamDenial = await context.request.post('http://127.0.0.1:8080/api/cases', {
    headers: { Authorization: basic(accounts[1]), Cookie: `JSESSIONID=${cookie.value}`, 'X-CSRF-TOKEN': csrf.token },
    data: creationFields, maxRetries: 0, maxRedirects: 0,
  })
  require(upstreamDenial.status() === 401 && upstreamDenial.headers()['www-authenticate'] === 'Basic realm="Realm"')
  await upstreamDenial.dispose()
  setInvestigatorActive(true)
  await login(accounts[1])
  enterStage('case creation CSRF authentication challenge')
  await navigate('/cases/new')
  await page.getByLabel('Title (required)', { exact: true }).fill('Synthetic expired identity')
  setInvestigatorActive(false)
  const postCount = creationPosts
  const deniedBootstrap = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/csrf')
  await page.getByRole('button', { name: 'Create case', exact: true }).click()
  const bootstrap = await deniedBootstrap
  require(bootstrap.status() === 401 && await bootstrap.headerValue('www-authenticate') === null)
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(creationPosts === postCount)
  require(monitor.clean())
  await protocol.send('Fetch.disable')
  setInvestigatorActive(true)
  await login(accounts[1])
  enterStage('case authentication challenge')
  await protocol.send('Fetch.enable', { handleAuthRequests: true,
    patterns: [{ urlPattern: 'https://127.0.0.1:5173/api/cases*' }] })
  setInvestigatorActive(false)
  const denied = await read('/cases', 401)
  require(await denied.headerValue('www-authenticate') === 'Basic realm="Realm"')
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  await expect(page.locator('.identity-summary')).toHaveCount(0)
  enterStage('case native authentication challenge')
  require(monitor.challenges === 0)
  enterStage('case authentication monitor')
  require(!monitor.failed)
  await protocol.send('Fetch.disable')
  setInvestigatorActive(true)
  await login(accounts[0])
  await read('/cases', 200)
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  await signOut()
  await login(accounts[1])
  validateCase(await (await read(casePath, 200)).json())
  enterStage('membership contracts and CSRF')
  const membershipPath = `/api/cases/${investigation.id}/memberships`
  const identityFor = async account => {
    const response = await context.request.get('https://127.0.0.1:5173/api/auth/me', { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 200)
    const identity = await response.json()
    await response.dispose()
    require(/^[0-9a-f-]{36}$/.test(identity.id))
    return identity.id
  }
  const analystId = await identityFor(accounts[2])
  const otherId = await identityFor(accounts[3])
  const fields = { userId: analystId, responsibility: 'ANALYST' }
  const grantRequest = async (account, fields, expected, token, path = membershipPath) => {
    const status = await page.evaluate(async ({ authorization, fields, token, path }) => {
      const response = await fetch(path, { method: 'POST', credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        headers: { Authorization: authorization, 'Content-Type': 'application/json', ...(token ? { 'X-CSRF-TOKEN': token } : {}) }, body: JSON.stringify(fields) })
      return response.status
    }, { authorization: basic(account), fields, token, path })
    require(status === expected)
  }
  await grantRequest(accounts[1], fields, 403)
  await grantRequest(accounts[1], fields, 403, 'synthetic-invalid-token')
  for (const invalid of [{}, { userId: 'invalid', responsibility: 'ANALYST' }, { ...fields, responsibility: 'ADMIN' },
    { ...fields, responsibility: 'MANAGER' }, { ...fields, userId: missingId }]) {
    await grantRequest(accounts[1], invalid, 400, await tokenFor(accounts[1]))
  }
  await grantRequest(accounts[0], fields, 403, await tokenFor(accounts[0]))
  await grantRequest(accounts[3], fields, 403, await tokenFor(accounts[3]))
  const anonymousToken = await tokenFor(accounts[1])
  const anonymousCookie = (await context.cookies()).find(cookie => cookie.name === 'JSESSIONID')
  const anonymousDenial = await context.request.post('http://127.0.0.1:8080' + membershipPath, {
    headers: { Cookie: `JSESSIONID=${anonymousCookie.value}`, 'X-CSRF-TOKEN': anonymousToken }, data: fields, maxRetries: 0, maxRedirects: 0,
  })
  require(anonymousDenial.status() === 401 && anonymousDenial.headers()['www-authenticate'] === 'Basic realm="Realm"')
  await anonymousDenial.dispose()
  enterStage('membership browser success')
  await expect(page.getByRole('button', { name: 'Grant membership', exact: true })).toBeVisible()
  await page.getByLabel('Target user UUID (required)', { exact: true }).fill(analystId)
  await page.getByLabel('Responsibility (required)', { exact: true }).selectOption('ANALYST')
  const grantResponse = page.waitForResponse(response => new URL(response.url()).pathname === membershipPath)
  await page.getByRole('button', { name: 'Grant membership', exact: true }).click()
  const granted = await grantResponse
  require(granted.status() === 201)
  require(JSON.stringify(granted.request().postDataJSON()) === JSON.stringify(fields))
  require(granted.request().headers().authorization === basic(accounts[1]) && Boolean(granted.request().headers()['x-csrf-token']))
  const membership = await granted.json()
  require(Object.keys(membership).sort().join(',') === 'active,assignedAt,assignedBy,caseId,responsibility,userId')
  require(membership.caseId === investigation.id && membership.userId === analystId && membership.responsibility === 'ANALYST')
  require(membership.active === true && membership.assignedBy === investigation.createdBy && Number.isFinite(Date.parse(membership.assignedAt)))
  await expect(page.getByRole('status')).toContainText(`Membership granted: ${analystId} as ANALYST.`)
  require((await context.cookies()).every(cookie => cookie.secure && cookie.httpOnly && cookie.sameSite === 'Strict'))
  enterStage('membership duplicate')
  const duplicate = page.waitForResponse(response => new URL(response.url()).pathname === membershipPath)
  await page.getByRole('button', { name: 'Grant membership', exact: true }).click()
  require((await duplicate).status() === 409)
  await expect(page.getByRole('alert')).toContainText('possibly inactive')
  await expect(page.getByRole('status')).not.toContainText('Membership granted:')
  await grantRequest(accounts[1], { userId: otherId, responsibility: 'INVESTIGATOR' }, 201, await tokenFor(accounts[1]))
  enterStage('membership access boundaries')
  await signOut(); await login(accounts[2])
  validateCase(await (await read(casePath, 200)).json())
  await expect(page.getByRole('button', { name: 'Grant membership', exact: true })).toHaveCount(0)
  const analystCases = await (await read('/cases', 200)).json()
  require(analystCases.length === 1 && analystCases[0].id === investigation.id)
  await read(`/cases/${initialCaseId}`, 404)
  await grantRequest(accounts[2], { userId: otherId, responsibility: 'MANAGER' }, 403, await tokenFor(accounts[2]))
  await signOut(); await login(accounts[3])
  validateCase(await (await read(casePath, 200)).json())
  // Investigator membership permits case reads but does not confer MANAGER authority.
  await page.getByLabel('Target user UUID (required)', { exact: true }).fill(analystId)
  await page.getByLabel('Responsibility (required)', { exact: true }).selectOption('ANALYST')
  const insufficient = page.waitForResponse(response => new URL(response.url()).pathname === membershipPath)
  await page.getByRole('button', { name: 'Grant membership', exact: true }).click()
  require((await insufficient).status() === 403)
  await expect(page.getByRole('alert')).toContainText('permission or CSRF session')
  await signOut(); await login(accounts[1]); await read(casePath, 200)
  enterStage('membership challenge')
  await protocol.send('Fetch.enable', { handleAuthRequests: true, patterns: [{ urlPattern: 'https://127.0.0.1:5173/api/*' }] })
  await page.getByLabel('Target user UUID (required)', { exact: true }).fill(analystId)
  await page.getByLabel('Responsibility (required)', { exact: true }).selectOption('ANALYST')
  deactivateNextMembership = true
  const membershipToken = page.waitForResponse(response => new URL(response.url()).pathname === '/api/auth/csrf')
  const challenge = page.waitForResponse(response => new URL(response.url()).pathname === membershipPath)
  await page.getByRole('button', { name: 'Grant membership', exact: true }).click()
  const challenged = await challenge
  require(challenged.status() === 401 && await challenged.headerValue('www-authenticate') === null)
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(!deactivateNextMembership && monitor.clean())
  const csrfForChallenge = await (await membershipToken).json()
  const challengeCookie = (await context.cookies()).find(cookie => cookie.name === 'JSESSIONID')
  const upstreamMembership = await context.request.post('http://127.0.0.1:8080' + membershipPath, {
    headers: { Authorization: basic(accounts[1]), Cookie: `JSESSIONID=${challengeCookie.value}`, 'X-CSRF-TOKEN': csrfForChallenge.token }, data: fields, maxRetries: 0, maxRedirects: 0,
  })
  require(upstreamMembership.status() === 401 && upstreamMembership.headers()['www-authenticate'] === 'Basic realm="Realm"')
  await upstreamMembership.dispose()
  await protocol.send('Fetch.disable')
  setInvestigatorActive(true)
  enterStage('membership audit')
  require(/^[0-9a-f-]{36}$/.test(investigation.id))
  const audit = execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1',
    '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], {
    input: `SELECT (SELECT count(*) FROM vault.security_event WHERE case_id='${investigation.id}' AND action='MEMBERSHIP_ASSIGNED' AND actor_id='${investigation.createdBy}' AND target_user_id IN ('${analystId}','${otherId}')), (SELECT count(*) FROM vault.security_event WHERE case_id='${investigation.id}' AND action='MEMBERSHIP_DENIED'), (SELECT count(*) FROM vault.case_membership WHERE case_id='${investigation.id}' AND active);`,
    encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 10_000,
  }).trim()
  // 2 grants, 4 policy denials (admin, nonmember, analyst, nonmanager), 3 members.
  // Validation, CSRF, duplicate and authentication rejections add no service grant/denial audit.
  require(audit === '2|4|3')
  await login(accounts[1])
  const evidencePaths = await checkEvidenceDiscovery({ page, context, accounts, container,
    caseId: investigation.id, otherCaseId: initialCaseId, ownerId: investigation.createdBy,
    basic, login, signOut, navigate, setStage: enterStage })
  await checkEvidenceUpload({ page, context, accounts, container, storage: fixture.storage,
    caseId: investigation.id, otherCaseId: initialCaseId, ownerId: investigation.createdBy,
    basic, login, signOut, navigate, setStage: enterStage })
  const downloadPaths = await checkEvidenceDownload({ page, context, accounts, container, storage: fixture.storage,
    caseId: investigation.id, otherCaseId: initialCaseId, ownerId: investigation.createdBy,
    basic, login, signOut, navigate, setStage: enterStage })
  await protocol.send('Fetch.enable', { handleAuthRequests: true, patterns: [{ urlPattern: 'https://127.0.0.1:5173/api/*' }] })
  const verificationPaths = await checkEvidenceVerification({ page, context, accounts, container, storage: fixture.storage, evidenceKey: fixture.evidenceKey,
    caseId: investigation.id, otherCaseId: initialCaseId, ownerId: investigation.createdBy,
    basic, login, signOut, navigate, setStage: enterStage })
  const custodyPaths = await checkCustody({ browser, page, context, accounts, container, storage: fixture.storage,
    caseId: investigation.id, otherCaseId: initialCaseId, ownerId: investigation.createdBy,
    basic, login, signOut, navigate, setStage: enterStage })
  enterStage('custody authentication monitor')
  await protocol.send('Fetch.disable')
  require(monitor.clean())
  enterStage('local sign-out')
  await signOut()
  require(await page.evaluate(async () => {
    const { authentication } = await import('/src/auth/client.ts')
    try { await authentication.request('/api/auth/me'); return false } catch { return true }
  }))
  await login(accounts[0])
  enterStage('account switch')
  await expect(page.locator('.identity-summary')).toHaveText(`${accounts[0].username} · ${accounts[0].role}`)
  const beforeRefresh = paths.length
  enterStage('refresh')
  await page.reload()
  await expect(page).toHaveURL('https://127.0.0.1:5173/login')
  require(paths.length === beforeRefresh)
  require(paths.every(path => ['/api/auth/me', '/api/auth/csrf', '/api/cases', `/api${casePath}`, `/api/cases/${missingId}`, membershipPath, `/api/cases/${initialCaseId}`].includes(path) || evidencePaths.has(path) || downloadPaths.has(path) || verificationPaths.has(path) || custodyPaths.has(path)))
  await context.close()
} catch {
  console.error(`Real browser authentication acceptance failed at ${stage}; no raw diagnostics emitted.`)
  process.exitCode = 1
} finally {
  clearTimeout(deadline)
  reportRun()
  accounts.forEach(account => { account.password = '' })
  try { await cleanup({ browser, frontend }) } catch {
    console.error('Browser/frontend cleanup could not be confirmed.')
    process.exitCode = 1
  }
}
