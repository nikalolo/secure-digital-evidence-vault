import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

const c = 'abcdef01-abcd-abcd-abcd-abcdef012345', e = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const api = `/api/cases/${c}/evidence/${e}`, path = api + '/verify'
const detail = { id: e, submittedBy: c, originalFilename: 'synthetic.bin', receivedAt: '2026-11-15T09:00:00Z', byteCount: 3, sha256: 'ab'.repeat(32), status: 'READY' }
const region = (page: Page) => page.getByRole('region', { name: 'Evidence integrity verification', exact: true })
const button = (page: Page) => region(page).getByRole('button')
const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
async function go(page: Page) { await navigateWithinApp(page, api.slice(4)); await expect(button(page)).toBeVisible() }
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.route('**' + api, route => route.fulfill({ json: detail }))
  await page.route('**/api/auth/me', route => route.fulfill({ json: { id: route.request().headers().authorization === 'Basic ' + Buffer.from('second:synthetic-password').toString('base64') ? e : c,
    username: 'synthetic', roles: [{ authority: 'ROLE_INVESTIGATOR' }] } }))
  await page.goto('/login'); await signIn(page)
})

test('verification keyboard all outcomes refresh CSRF use empty authenticated POST and accessible observations', async ({ page }) => {
  let csrf = 0, posts = 0
  page.on('request', req => { if (req.url().endsWith('/api/auth/csrf')) csrf++ })
  for (const outcome of ['VERIFIED', 'MISMATCH', 'MISSING', 'AUTHENTICATION_FAILED', 'ERROR']) {
    await page.route('**' + path, route => {
      posts++; const request = route.request(); expect(request.method()).toBe('POST'); expect(request.postData()).toBeNull()
      expect(request.headers().authorization).toMatch(/^Basic /); expect(request.headers()['x-csrf-token']).toBe('synthetic-token')
      expect(request.headers()['idempotency-key']).toBeUndefined(); expect(request.headers()['content-type']).toBeUndefined()
      return route.fulfill({ headers, json: { outcome } })
    })
    await go(page); await button(page).focus(); await page.keyboard.press('Enter')
    await expect(region(page).getByRole('status')).toContainText(`Completed observation: ${outcome}.`)
    await expect(region(page)).toContainText(outcome === 'VERIFIED' ? 'for this observation' : 'Integrity was not confirmed')
    await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).toContainText('READY (publication only). A separate')
    expect(csrf).toBe(posts); await accessible(page)
    await navigateWithinApp(page, '/'); await page.unroute('**' + path)
  }
  expect(posts).toBe(5)
  expect(await page.evaluate(async () => [localStorage.length, sessionStorage.length, (await indexedDB.databases()).length])).toEqual([0, 0, 0])
})

test('verification malformed schema headers statuses and network failure never claim confirmed integrity or retry', async ({ page }) => {
  for (const variant of ['unknown', 'extra', 'json', 'large', 'type', 'cache', 'network', '201', '400', '403', '404', '409', '503', '401']) {
    let posts = 0
    await page.route('**' + path, route => {
      posts++; if (variant === 'network') return route.abort('failed')
      return route.fulfill({ status: /^\d+$/.test(variant) ? Number(variant) : 200,
        headers: { ...headers, ...(variant === 'type' ? { 'Content-Type': 'text/html' } : {}), ...(variant === 'cache' ? { 'Cache-Control': 'private' } : {}) },
        body: variant === 'json' ? '{' : variant === 'large' ? 'x'.repeat(4097) : JSON.stringify(variant === 'extra' ? { outcome: 'VERIFIED', private: 'sensitive' } : { outcome: variant === 'unknown' ? 'UNKNOWN' : 'VERIFIED' }) })
    })
    await go(page); await button(page).click()
    if (variant === '401') { await expect(page).toHaveURL('/login'); await signIn(page) }
    else { await expect(region(page).getByRole('alert')).not.toBeEmpty(); await expect(region(page).getByRole('status')).toBeEmpty(); await expect(region(page)).not.toContainText('sensitive') }
    expect(posts).toBe(1); await navigateWithinApp(page, '/'); await page.unroute('**' + path)
  }
})

test('verification cancelled or failed CSRF never posts and duplicate clicks remain single operations', async ({ page }) => {
  for (const action of ['failed', 'route', 'logout']) {
    let release!: () => void, started!: () => void, posts = 0
    const gate = new Promise<void>(done => { release = done }), ready = new Promise<void>(done => { started = done })
    await go(page)
    await page.route('**/api/auth/csrf', async route => { started(); await gate; await route.fulfill({ status: action === 'failed' ? 403 : 200, json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic' } }).catch(() => {}) }, { times: 1 })
    const monitor = (request: import('@playwright/test').Request) => { if (request.url().endsWith(path)) posts++ }; page.on('request', monitor)
    await button(page).click(); await ready; await expect(button(page)).toBeDisabled(); await button(page).dispatchEvent('click')
    if (action === 'route') await navigateWithinApp(page, '/cases')
    if (action === 'logout') { await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login') }
    release()
    if (action === 'failed') await expect(region(page).getByRole('alert')).toBeVisible()
    else await expect(region(page)).toHaveCount(0)
    expect(posts).toBe(0); page.off('request', monitor)
    if (action === 'logout') await signIn(page)
    await navigateWithinApp(page, '/')
  }
})

// A controlled Fetch response ignores AbortSignal deliberately, exercising guards
// even when a transport delivers stale headers or EOF after cancellation.
async function installGate(page: Page, phase: 'headers' | 'body', status: number) {
  await page.evaluate(({ path, phase, status }) => {
    const original = window.fetch, state = { started: false, released: false, cancelled: false, posts: 0, release: () => {} }
    Object.assign(window, { verificationGate: state })
    window.fetch = async (...args) => {
      if (String(args[0]) !== path) return original(...args)
      state.posts++; state.started = true
      if (phase === 'headers') { await new Promise<void>(done => { state.release = done }); state.released = true; return new Response('{"outcome":"VERIFIED"}', { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }) }
      return new Response(new ReadableStream<Uint8Array>({ pull(controller) {
        controller.enqueue(new TextEncoder().encode('{"outcome":'))
        return new Promise<void>(done => { state.release = () => { try { controller.enqueue(new TextEncoder().encode('"VERIFIED"}')); controller.close() } catch { /* cancelled source */ } state.released = true; done() } })
      }, cancel() { state.cancelled = true } }, { highWaterMark: 0 }), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })
    }
  }, { path, phase, status })
}
const gate = (page: Page) => page.evaluate(() => {
  const g = (window as unknown as { verificationGate: { started: boolean; released: boolean; cancelled: boolean; posts: number } }).verificationGate
  return { started: g.started, released: g.released, cancelled: g.cancelled, posts: g.posts }
})
async function releaseGate(page: Page) { await page.evaluate(() => (window as unknown as { verificationGate: { release: () => void } }).verificationGate.release()) }

test('verification late headers and 401 cannot affect new routes logout or distinct account UUIDs', async ({ page }) => {
  for (const action of ['route', 'logout', 'switch']) for (const status of [200, 401]) {
    await go(page); await installGate(page, 'headers', status); await button(page).click(); await expect.poll(async () => (await gate(page)).started).toBe(true)
    await expect(button(page)).toBeDisabled(); await button(page).dispatchEvent('click'); expect((await gate(page)).posts).toBe(1)
    if (action === 'route') await navigateWithinApp(page, '/cases')
    else { await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login'); if (action === 'switch') await signIn(page, 'second') }
    const destination = page.url(); await releaseGate(page); await expect.poll(async () => (await gate(page)).released).toBe(true)
    // Await the transport's cancelled signal and actual protected-screen state.
    expect(page.url()).toBe(destination); await expect(region(page)).toHaveCount(0)
    if (action === 'switch') expect(await page.evaluate(async () => (await import(String('/src/auth/client.ts'))).authentication.getSnapshot().identity?.id)).toBe(e)
    if (action === 'logout') await signIn(page)
    await page.reload(); await signIn(page)
  }
})

test('verification body cancellation timeout and independent download never expose stale observations', async ({ page }) => {
  for (const action of ['route', 'logout', 'switch', 'timeout']) {
    await go(page); await installGate(page, 'body', 200)
    if (action === 'timeout') await page.clock.install()
    await button(page).click(); await expect.poll(async () => (await gate(page)).started).toBe(true)
    if (action === 'route') await navigateWithinApp(page, '/cases')
    if (action === 'logout' || action === 'switch') { await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login'); if (action === 'switch') await signIn(page, 'second') }
    if (action === 'timeout') { await page.clock.runFor(20001); await page.clock.resume(); await expect(region(page).getByRole('alert')).toContainText('could be confirmed'); await expect(region(page).getByRole('status')).toBeEmpty() }
    await expect.poll(async () => (await gate(page)).cancelled).toBe(true); await releaseGate(page)
    if (action === 'logout') await signIn(page)
    await page.reload(); await signIn(page)
  }
  await go(page); await installGate(page, 'headers', 200); await button(page).click(); await expect.poll(async () => (await gate(page)).started).toBe(true)
  await page.route('**' + api + '/download', route => route.fulfill({ headers: { 'Content-Type': 'application/octet-stream', 'Content-Length': '3', 'Content-Disposition': 'attachment; filename="synthetic.bin"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }, body: Buffer.from([0, 127, 255]) }))
  const downloaded = page.waitForEvent('download'); await page.getByRole('button', { name: 'Download evidence', exact: true }).click(); await downloaded
  await expect(button(page)).toBeDisabled(); await releaseGate(page); await expect(region(page).getByRole('status')).toContainText('Completed observation: VERIFIED')
})

test('verification role gates and real proxy deny GET query slash and unsupported methods', async ({ page, request }) => {
  for (const role of ['ANALYST', 'ADMIN', 'AUDITOR']) {
    await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login')
    await page.route('**/api/auth/me', route => route.fulfill({ json: { id: c, username: 'synthetic', roles: [{ authority: 'ROLE_' + role }] } }))
    await signIn(page); await navigateWithinApp(page, api.slice(4))
    if (role === 'ANALYST') await expect(button(page)).toBeVisible()
    else await expect(page.getByText('ADMIN and AUDITOR have no verification bypass.', { exact: false })).toBeVisible()
  }
  for (const method of ['GET', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) expect((await request.fetch(path, { method })).status()).toBe(404)
  for (const suffix of ['/', '?x=1', '/extra']) expect((await request.post(path + suffix)).status()).toBe(404)
})
