import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

const caseId = 'abcdef01-abcd-abcd-abcd-abcdef012345'
const actor = '00000000-0000-0000-0000-000000000003'
const id = 'abcdef03-abcd-abcd-abcd-abcdef012345'
const path = `/cases/${caseId}/evidence/upload`
const api = `/api/cases/${caseId}/evidence`
const file = { name: 'synthetic.bin', mimeType: 'application/octet-stream', buffer: Buffer.from('abc') }
const receipt = { id, caseId, submittedBy: actor, originalFilename: file.name, receivedAt: '2026-11-15T09:00:00Z', byteCount: 3, sha256: 'ab'.repeat(32) }
const input = (page: Page) => page.getByLabel('Evidence file (required)', { exact: true })
const submit = (page: Page) => page.getByRole('button', { name: 'Upload evidence', exact: true })
async function go(page: Page) { await navigateWithinApp(page, path); await expect(submit(page)).toBeVisible() }
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.route('**/api/auth/me', route => {
    const username = Buffer.from(route.request().headers().authorization.slice(6), 'base64').toString().split(':')[0]
    return route.fulfill({ json: { id: username === 'second' ? id : actor, username, roles: [{ authority: 'ROLE_INVESTIGATOR' }] } })
  })
  await page.goto('/login'); await signIn(page)
})

test('upload keyboard success sends raw synthetic bytes and shows only validated ingestion receipt', async ({ page }) => {
  let posts = 0
  await page.route('**' + api, route => {
    if (route.request().method() !== 'POST') return route.fulfill({ json: { items: [], nextCursor: null } })
    posts++; const headers = route.request().headers()
    expect(headers['content-type']).toBe('application/octet-stream'); expect(headers['x-evidence-filename']).toBe(file.name)
    expect(headers['idempotency-key']).toMatch(/^[0-9a-f-]{36}$/); expect(headers['x-csrf-token']).toBe('synthetic-token')
    expect(headers.authorization).toMatch(/^Basic /); expect(route.request().postDataBuffer()).toEqual(file.buffer)
    return route.fulfill({ status: 201, json: receipt })
  })
  await go(page); await input(page).setInputFiles(file); await accessible(page)
  await submit(page).focus(); await page.keyboard.press('Enter')
  await expect(page.getByRole('region', { name: 'Upload receipt' })).toContainText(receipt.sha256)
  await expect(page.getByText('not a new integrity verification result.', { exact: false })).toBeVisible()
  await expect(submit(page)).toBeDisabled(); expect(posts).toBe(1); await accessible(page)
  await expect(page.locator('main img, main iframe, main object, main script, a[download]')).toHaveCount(0)
  expect(await page.evaluate(async () => [localStorage.length, sessionStorage.length, (await indexedDB.databases()).length])).toEqual([0, 0, 0])
  await expect(page.getByRole('link', { name: 'View evidence metadata' })).toHaveAttribute('href', `/cases/${caseId}/evidence/${id}`)
  await page.getByRole('button', { name: 'Upload another file' }).click()
  await expect(input(page)).toBeEnabled(); await expect(submit(page)).toBeEnabled()
  await expect(page.getByRole('region', { name: 'Upload receipt' })).toHaveCount(0)
})
test('upload invalid files and identifiers fail locally with keyboard and mobile feedback', async ({ page }) => {
  let posts = 0; page.on('request', request => { if (request.method() === 'POST') posts++ })
  await go(page); await submit(page).click(); await expect(input(page)).toBeFocused()
  for (const candidate of [{ ...file, buffer: Buffer.alloc(0) }, { ...file, name: 'bad:name' }, { ...file, name: '漢.bin' }, { ...file, buffer: Buffer.alloc(10485761) }]) {
    await input(page).setInputFiles(candidate); await submit(page).click(); await expect(page.getByRole('alert')).not.toBeEmpty()
    await expect(input(page)).toBeFocused()
  }
  await accessible(page); expect(posts).toBe(0)
  await navigateWithinApp(page, '/cases/invalid/evidence/upload'); await expect(page.getByRole('heading', { name: 'Upload unavailable' })).toBeVisible()
  await expect(page.locator('input[type=file]')).toHaveCount(0)
})
test('upload pending CSRF and POST prevent duplicate submission and preserve retry key', async ({ page }) => {
  let releaseToken!: () => void; let releasePost!: () => void; let observed!: () => void
  const token = new Promise<void>(resolve => { releaseToken = resolve }); const pending = new Promise<void>(resolve => { releasePost = resolve })
  const started = new Promise<void>(resolve => { observed = resolve }); const keys: string[] = []
  await page.route('**/api/auth/csrf', async route => { await token; await route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'fresh-synthetic' } }) })
  await page.route('**' + api, async route => { keys.push(route.request().headers()['idempotency-key']); observed(); await pending; await route.abort('failed') })
  await go(page); await input(page).setInputFiles(file); await submit(page).click()
  await expect(page.getByRole('button', { name: 'Uploading…' })).toBeDisabled(); expect(keys).toHaveLength(0)
  await page.locator('form').dispatchEvent('submit'); expect(keys).toHaveLength(0)
  releaseToken(); await started
  await page.locator('form').dispatchEvent('submit'); expect(keys).toHaveLength(1)
  releasePost(); await expect(page.getByRole('alert')).toContainText('may already have completed')
  await expect(input(page)).toBeDisabled(); await page.getByRole('button', { name: 'Retry same upload' }).click()
  await expect.poll(() => keys.length).toBe(2); await expect(page.getByRole('alert')).toBeVisible()
  expect(keys[0]).toBe(keys[1])
})
test('upload denied conflict size server malformed and unexpected outcomes never fabricate success', async ({ page }) => {
  for (const status of [400, 403, 404, 409, 413, 503, 202, 201, 401]) {
    let posts = 0
    await page.route('**' + api, route => { posts++; return route.fulfill({ status, json: status === 202 ? receipt : { ...receipt, nonce: 'synthetic-private' } }) })
    await go(page); await input(page).setInputFiles(file); await submit(page).click()
    if (status === 401) { await expect(page).toHaveURL('/login'); await signIn(page) }
    else { await expect(page.getByRole('alert')).not.toBeEmpty(); await expect(page.getByRole('region', { name: 'Upload receipt' })).toHaveCount(0) }
    expect(posts).toBe(1); await expect(page.getByText('synthetic-private')).toHaveCount(0)
    await navigateWithinApp(page, '/'); await page.unroute('**' + api)
  }
})
test('upload navigation logout and account changes discard late success and denial', async ({ page }) => {
  for (const action of ['navigate', 'logout', 'switch']) for (const status of [201, 401]) {
    let release!: () => void; let observed!: () => void; let delivered!: () => void
    const pending = new Promise<void>(resolve => { release = resolve }); const started = new Promise<void>(resolve => { observed = resolve }); const done = new Promise<void>(resolve => { delivered = resolve })
    await page.route('**' + api, async route => { observed(); await pending; await route.fulfill({ status, json: receipt }).catch(() => {}); delivered() }, { times: 1 })
    await go(page); await input(page).setInputFiles(file); await submit(page).click(); await started
    if (action === 'navigate') await page.getByRole('link', { name: 'Return to case', exact: true }).click()
    else { await page.getByRole('button', { name: 'Local sign-out' }).click(); await expect(page).toHaveURL('/login'); if (action === 'switch') await signIn(page, 'second') }
    const destination = page.url(); release(); await done
    // Route changes hide stale receipt; late 401 within the same account still signs out.
    if (action === 'navigate' && status === 401) await expect(page).toHaveURL('/login')
    else await expect(page).toHaveURL(destination)
    await expect(page.getByRole('region', { name: 'Upload receipt' })).toHaveCount(0)
    if (action === 'switch') {
      await expect(page.locator('.identity-summary')).toContainText('second')
      await page.getByRole('button', { name: 'Local sign-out' }).click()
      await expect(page).toHaveURL('/login'); await signIn(page)
    }
    if (action === 'logout' || action === 'navigate' && status === 401) await signIn(page)
    await navigateWithinApp(page, '/')
  }
})
test('upload roles CSRF and real proxy boundaries deny unsupported mutations', async ({ page, request }) => {
  await go(page)
  await page.route('**/api/auth/csrf', route => route.fulfill({ status: 403, json: {} }))
  let posts = 0; page.on('request', request => { if (request.method() === 'POST') posts++ })
  await input(page).setInputFiles(file); await submit(page).click(); await expect(page.getByRole('alert')).toContainText('CSRF')
  expect(posts).toBe(0)
  for (const role of ['ADMIN', 'AUDITOR', 'ANALYST']) {
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await page.unroute('**/api/auth/csrf'); await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic' } }))
    await page.route('**/api/auth/me', route => route.fulfill({ json: { id: actor, username: 'synthetic', roles: [{ authority: 'ROLE_' + role }] } }))
    await signIn(page); await navigateWithinApp(page, path); await expect(page.locator('input[type=file]')).toHaveCount(0)
    await expect(page.getByText('ADMIN has no bypass.', { exact: false })).toBeVisible()
  }
  for (const method of ['PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) expect((await request.fetch(api, { method })).status()).toBe(404)
  for (const suffix of ['/', '?x=1', `/${id}`, `/${id}/download`, `/${id}/verify/`, `/${id}/verify?x=1`, `/${id}/custody`]) expect((await request.post(api + suffix, { data: 'synthetic' })).status()).toBe(404)
  expect((await request.get(api + `/${id}/verify`)).status()).toBe(404)
})
