import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

const c = 'abcdef01-abcd-abcd-abcd-abcdef012345', e = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const api = `/api/cases/${c}/evidence/${e}`
const detail = { id: e, submittedBy: c, originalFilename: 'synthetic.bin', receivedAt: '2026-11-15T09:00:00Z', byteCount: 3, sha256: 'ab'.repeat(32), status: 'READY' }
const headers = { 'Content-Type': 'application/octet-stream', 'Content-Length': '3', 'Content-Disposition': 'attachment; filename="synthetic.bin"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
const bytes = Buffer.from([0, 127, 255])
const button = (page: Page) => page.getByRole('button', { name: 'Download evidence', exact: true })
async function go(page: Page) { await navigateWithinApp(page, api.slice(4)); await expect(button(page)).toBeVisible() }
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.route('**' + api, route => route.fulfill({ json: detail }))
  await page.addInitScript(() => {
    const create = URL.createObjectURL.bind(URL), revoke = URL.revokeObjectURL.bind(URL)
    const active = new Set<string>()
    Object.assign(globalThis, { downloadUrls: active })
    URL.createObjectURL = blob => { const url = create(blob); active.add(url); return url }
    URL.revokeObjectURL = url => { active.delete(url); revoke(url) }
  })
  await page.goto('/login'); await signIn(page)
})

test('download keyboard browser handoff preserves bytes headers accessibility and cleans URLs', async ({ page }) => {
  let requests = 0, csrf = 0
  page.on('request', req => { if (req.url().endsWith('/api/auth/csrf')) csrf++ })
  await page.route('**' + api + '/download', route => {
    requests++; expect(route.request().method()).toBe('GET'); expect(route.request().postData()).toBeNull()
    expect(route.request().headers().authorization).toMatch(/^Basic /)
    expect(route.request().headers()['x-csrf-token']).toBeUndefined(); expect(route.request().headers().cookie).toBeUndefined()
    return route.fulfill({ status: 200, headers, body: bytes })
  })
  await go(page); await accessible(page)
  const downloaded = page.waitForEvent('download'); await button(page).focus(); await page.keyboard.press('Enter')
  const download = await downloaded; expect(download.suggestedFilename()).toBe('synthetic.bin')
  const stream = await download.createReadStream(); const chunks = []; for await (const chunk of stream!) chunks.push(chunk)
  expect(Buffer.concat(chunks)).toEqual(bytes)
  await expect(page.getByRole('region', { name: 'Evidence download', exact: true }).getByRole('status')).toContainText('saving is not confirmed')
  await expect.poll(() => page.evaluate(() => (globalThis as unknown as { downloadUrls: Set<string> }).downloadUrls.size)).toBe(0)
  expect(requests).toBe(1); expect(csrf).toBe(0); await accessible(page)
  await page.clock.install()
  for (const action of ['route', 'logout']) {
    await go(page)
    const handed = page.waitForEvent('download'); await button(page).click(); await handed
    expect(await page.evaluate(() => (globalThis as unknown as { downloadUrls: Set<string> }).downloadUrls.size)).toBe(1)
    if (action === 'route') await navigateWithinApp(page, '/cases')
    else await page.getByRole('button', { name: 'Local sign-out' }).click()
    await expect.poll(() => page.evaluate(() => (globalThis as unknown as { downloadUrls: Set<string> }).downloadUrls.size)).toBe(0)
  }
  await page.clock.resume()
  expect(await page.evaluate(async () => [localStorage.length, sessionStorage.length, (await indexedDB.databases()).length])).toEqual([0, 0, 0])
  await expect(page.locator('main img, main iframe, main object, a[download]')).toHaveCount(0)
})
test('download pending duplicate clicks and scope changes never hand off stale bytes', async ({ page }) => {
  for (const action of ['route', 'logout', 'switch']) for (const status of [200, 401]) {
    let release!: () => void, observed!: () => void
    const pending = new Promise<void>(done => { release = done }), started = new Promise<void>(done => { observed = done })
    let requests = 0, downloads = 0
    const monitor = () => { downloads++ }; page.on('download', monitor)
    await page.route('**' + api + '/download', async route => { requests++; observed(); await pending; await route.fulfill({ status, headers, body: bytes }).catch(() => {}) }, { times: 1 })
    await go(page); await button(page).click(); await started
    await expect(page.getByRole('button', { name: 'Preparing download…' })).toBeDisabled()
    await page.getByRole('button', { name: 'Preparing download…' }).dispatchEvent('click'); expect(requests).toBe(1)
    if (action === 'route') await navigateWithinApp(page, '/cases')
    else { await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login'); if (action === 'switch') await signIn(page, 'second') }
    const destination = page.url(); release()
    await page.waitForTimeout(100)
    expect(page.url()).toBe(destination); expect(downloads).toBe(0)
    expect(await page.evaluate(() => (globalThis as unknown as { downloadUrls: Set<string> }).downloadUrls.size)).toBe(0)
    page.off('download', monitor)
    if (action === 'logout') await signIn(page)
    await navigateWithinApp(page, '/')
  }
})
test('download failures malformed responses and timeout never fabricate browser handoff', async ({ page }) => {
  let downloads = 0; page.on('download', () => { downloads++ })
  for (const variant of ['network', 'timeout', 'truncated', 'oversized', 'type', 'filename', 'range', '202', '206', '403', '404', '409', '503', '401']) {
    await page.route('**' + api + '/download', async route => {
      if (variant === 'network') return route.abort('failed')
      if (variant === 'timeout') return // Held until client abort/page disposal.
      const status = /^\d+$/.test(variant) ? Number(variant) : 200
      return route.fulfill({ status, headers: { ...headers, ...(variant === 'type' ? { 'Content-Type': 'text/html' } : {}),
        ...(variant === 'filename' ? { 'Content-Disposition': 'attachment; filename="../private.bin"' } : {}),
        ...(variant === 'oversized' ? { 'Content-Length': '16777217' } : {}), ...(variant === 'range' ? { 'Content-Range': 'bytes 0-2/3' } : {}) }, body: variant === 'truncated' ? Buffer.from('ab') : bytes })
    })
    await go(page)
    if (variant === 'timeout') await page.clock.install()
    await button(page).click()
    if (variant === 'timeout') { await page.clock.runFor(20001); await page.clock.resume() }
    if (variant === '401') { await expect(page).toHaveURL('/login'); await signIn(page) }
    else { await expect(page.getByRole('alert')).not.toBeEmpty(); await accessible(page) }
    expect(downloads).toBe(0)
    await navigateWithinApp(page, '/'); await page.unroute('**' + api + '/download')
  }
})
test('download handoff failure cleans URL and role restrictions preserve proxy boundaries', async ({ page, request }) => {
  await page.route('**' + api + '/download', route => route.fulfill({ status: 200, headers, body: bytes }))
  await go(page)
  await page.evaluate(() => { HTMLAnchorElement.prototype.click = () => { throw new Error('synthetic handoff refusal') } })
  await button(page).click(); await expect(page.getByRole('alert')).toBeVisible()
  expect(await page.evaluate(() => (globalThis as unknown as { downloadUrls: Set<string> }).downloadUrls.size)).toBe(0)
  for (const role of ['ANALYST', 'ADMIN', 'AUDITOR']) {
    await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login')
    await page.route('**/api/auth/me', route => route.fulfill({ json: { id: c, username: 'synthetic', roles: [{ authority: 'ROLE_' + role }] } }))
    await signIn(page); await navigateWithinApp(page, api.slice(4))
    if (role === 'ANALYST') await expect(button(page)).toBeVisible()
    else { await expect(button(page)).toHaveCount(0); await expect(page.getByText('ADMIN and AUDITOR have no byte access.', { exact: false })).toBeVisible() }
  }
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) expect((await request.fetch(api + '/download', { method })).status()).toBe(404)
  for (const suffix of ['/download/', '/download?x=1', '/verify', '/custody?after=-2']) expect((await request.get(api + suffix)).status()).toBe(404)
})
