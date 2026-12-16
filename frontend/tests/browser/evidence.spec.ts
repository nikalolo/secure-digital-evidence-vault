import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, navigateWithinApp, signIn } from './auth-fixture'

const caseId = 'abcdef01-abcd-abcd-abcd-abcdef012345'
const otherCase = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const id = 'abcdef03-abcd-abcd-abcd-abcdef012345'
const secondId = 'abcdef04-abcd-abcd-abcd-abcdef012345'
const casePath = `/cases/${caseId}`
const listPath = `${casePath}/evidence`
const apiPath = `/api${listPath}`
const listPattern = new RegExp(`${apiPath}(?:\\?.*)?$`)
const item = { id, originalFilename: '<script>synthetic</script>.bin', receivedAt: '2026-11-14T09:00:00.123456Z',
  submittedBy: secondId, byteCount: 42, sha256: 'ab'.repeat(32), status: 'READY' }
const second = { ...item, id: secondId, originalFilename: 'Second synthetic record.bin' }
async function go(page: Page, path = listPath) {
  await navigateWithinApp(page, path)
  await expect(page).toHaveURL(path)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(path.endsWith('/evidence') ? 'Evidence discovery' : 'Evidence details')
}
async function away(page: Page) {
  await navigateWithinApp(page, '/'); await expect(page.getByRole('heading', { level: 1 })).toHaveText('Dashboard')
}
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.route(`**/api/cases/${caseId}`, route => route.fulfill({ json: { id: caseId, title: 'Synthetic evidence case', description: '', responsibleInvestigator: id, createdBy: id, createdAt: item.receivedAt } }))
  await page.goto('/login'); await signIn(page)
})

test('evidence listing and metadata details support keyboard mobile layout and safe text', async ({ page }) => {
  const reads: string[] = []
  await page.route(listPattern, route => {
    reads.push(route.request().url()); expect(route.request().method()).toBe('GET')
    expect(route.request().headers().authorization).toMatch(/^Basic /)
    expect(route.request().headers().cookie).toBeUndefined()
    return route.fulfill({ json: { items: [item], nextCursor: null } })
  })
  await page.route(`**${apiPath}/${id}`, route => {
    reads.push(route.request().url()); expect(route.request().method()).toBe('GET')
    expect(route.request().headers().cookie).toBeUndefined()
    return route.fulfill({ json: item })
  })
  await navigateWithinApp(page, casePath)
  await page.getByRole('link', { name: 'Browse evidence metadata' }).focus()
  await page.keyboard.press('Enter')
  const link = page.getByRole('link', { name: item.originalFilename, exact: true })
  await expect(link).toBeVisible(); await accessible(page)
  await link.focus(); await page.keyboard.press('Enter')
  const details = page.getByRole('region', { name: 'Evidence acquisition metadata' })
  await expect(details).toContainText(item.originalFilename)
  for (const value of [id, item.submittedBy, item.receivedAt, item.sha256, '42 bytes']) await expect(details).toContainText(value)
  await expect(details).toContainText('A separate integrity observation does not change acquisition metadata')
  await expect(page.locator('main script, main img, main iframe, main object, input[type=file]')).toHaveCount(0)
  await accessible(page)
  await page.getByRole('link', { name: 'Return to evidence list' }).click()
  await expect(link).toBeVisible()
  await page.getByRole('link', { name: 'Return to case', exact: true }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Case details')
  // StrictMode may replay mount effects; only metadata GET paths are permitted.
  expect(reads.length).toBeGreaterThanOrEqual(3)
  expect(reads.every(url => new URL(url).pathname === apiPath || new URL(url).pathname === `${apiPath}/${id}`)).toBe(true)
  expect(await page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length, dbs: (await indexedDB.databases()).length }))).toEqual({ local: 0, session: 0, dbs: 0 })
})

test('evidence loading empty results and unavailable identifiers send no unsupported requests', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  let reads = 0
  await page.route(listPattern, async route => { reads++; await pending; await route.fulfill({ json: { items: [], nextCursor: null } }) })
  await go(page)
  await expect(page.getByRole('heading', { name: 'Loading evidence metadata' })).toBeVisible()
  await accessible(page); release()
  await expect(page.getByRole('heading', { name: 'No published evidence' })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Next page', exact: true })).toBeDisabled()
  await accessible(page)
  const initialReads = reads
  for (const path of ['/cases/invalid/evidence', `${listPath}/invalid`]) {
    await go(page, path)
    await expect(page.getByRole('heading', { name: 'Evidence metadata unavailable' })).toBeVisible()
    await expect(page.getByText('Use complete case and evidence UUIDs.', { exact: false })).toBeVisible()
  }
  expect(initialReads).toBeGreaterThan(0)
  expect(reads).toBe(initialReads)
})

test('evidence cursor pages follow opaque server positions and recheck previous pages', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  const cursors: (string | null)[] = []
  await page.route(listPattern, async route => {
    const query = new URL(route.request().url()).searchParams
    expect(query.get('limit')).toBe('50')
    const cursor = query.get('cursor'); cursors.push(cursor)
    if (cursor === 'opaque_A-9') await pending
    await route.fulfill({ json: cursor === null ? { items: [item], nextCursor: 'opaque_A-9' } :
      cursor === 'opaque_A-9' ? { items: [second], nextCursor: 'opaque_B-9' } : { items: [{ ...second, id: caseId, originalFilename: 'Last record' }], nextCursor: null } })
  })
  await go(page); await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toBeVisible()
  const initialReads = cursors.length
  expect(cursors.every(cursor => cursor === null)).toBe(true)
  const next = page.getByRole('button', { name: 'Next page', exact: true })
  await next.focus(); await page.keyboard.press('Enter')
  await expect.poll(() => cursors.filter(cursor => cursor === 'opaque_A-9').length).toBe(1)
  await expect(next).toBeDisabled(); await next.press('Enter')
  expect(cursors.length).toBe(initialReads + 1)
  release(); await expect(page.getByRole('link', { name: second.originalFilename, exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toHaveCount(0)
  await next.click(); await expect(page.getByRole('link', { name: 'Last record', exact: true })).toBeVisible()
  await expect(next).toBeDisabled(); await accessible(page)
  await page.getByRole('button', { name: 'Previous page', exact: true }).click()
  await expect(page.getByRole('link', { name: second.originalFilename, exact: true })).toBeVisible()
  await page.getByRole('button', { name: 'Start over', exact: true }).click()
  await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toBeVisible()
  expect(cursors.filter(cursor => cursor !== null)).toEqual(['opaque_A-9', 'opaque_B-9', 'opaque_A-9'])
  expect(cursors.filter(cursor => cursor === null).length).toBe(initialReads + 1)
  await expect(page).toHaveURL(listPath)
})

test('evidence HTTP and network denials stay bounded without leaking response details', async ({ page }) => {
  for (const path of [listPath, `${listPath}/${id}`]) for (const status of [400, 403, 404, 500, 503, 0, 401]) {
    const pattern = path === listPath ? listPattern : `**/api${path}`
    let reads = 0
    await page.route(pattern, route => { reads++; return status === 0 ? route.abort('failed') : route.fulfill({ status, json: { detail: 'synthetic-private-diagnostic' } }) })
    if (status === 401) await navigateWithinApp(page, path); else await go(page, path)
    if (status === 401) {
      await expect(page).toHaveURL('/login'); await expect(page.locator('.identity-summary')).toHaveCount(0)
      await signIn(page)
    } else {
      const alert = page.getByRole('alert'); await expect(alert).not.toBeEmpty()
      if (status === 404) await expect(alert).toContainText('unavailable or you do not have access')
      if (status === 403) await expect(alert).toContainText('access was denied')
      if (status === 400) await expect(alert).toContainText('Start over')
      await expect(page.getByRole('button', { name: 'Try again', exact: true })).toBeEnabled()
    }
    await expect(page.getByText('synthetic-private-diagnostic')).toHaveCount(0)
    // One request per mount effect, including the development StrictMode replay.
    expect(reads).toBeGreaterThanOrEqual(1); expect(reads).toBeLessThanOrEqual(2)
    await page.unroute(pattern); await away(page)
  }
})

test('evidence malformed pages and details fail closed without private fields or previews', async ({ page }) => {
  for (const payload of [{ items: [item], nextCursor: 'bad token' }, { items: [item, item], nextCursor: null }, { items: [{ ...item, nonce: 'synthetic-private-nonce' }], nextCursor: null }]) {
    await page.route(listPattern, route => route.fulfill({ json: payload }))
    await go(page); await expect(page.getByRole('alert')).toContainText('response may be invalid')
    await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toHaveCount(0)
    await page.unroute(listPattern); await away(page)
  }
  for (const payload of [{ ...item, byteCount: '42' }, { ...item, status: 'FAILED' }, { ...item, id: secondId }]) {
    await page.route(`**${apiPath}/${id}`, route => route.fulfill({ json: payload }))
    await go(page, `${listPath}/${id}`); await expect(page.getByRole('alert')).toContainText('response may be invalid')
    await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).toHaveCount(0)
    await page.unroute(`**${apiPath}/${id}`); await away(page)
  }
  await expect(page.getByText('synthetic-private-nonce')).toHaveCount(0)
})

test('evidence stale route and page responses cannot replace newer case screens', async ({ page }) => {
  let release!: () => void; let observed!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  const started = new Promise<void>(resolve => { observed = resolve })
  await page.route(`**${apiPath}/${id}`, async route => { observed(); await pending; await route.fulfill({ json: item }) })
  await page.route(`**${apiPath}/${secondId}`, route => route.fulfill({ json: second }))
  await go(page, `${listPath}/${id}`); await started
  await go(page, `${listPath}/${secondId}`)
  await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).toContainText(second.originalFilename)
  const delivered = page.waitForResponse(response => new URL(response.url()).pathname === `${apiPath}/${id}`)
  release(); expect(await (await delivered).finished()).toBeNull()
  await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).not.toContainText(item.originalFilename)
  let releasePage!: () => void
  const nextPage = new Promise<void>(resolve => { releasePage = resolve })
  let observedPage!: () => void
  const pageStarted = new Promise<void>(resolve => { observedPage = resolve })
  await page.route(listPattern, async route => {
    if (new URL(route.request().url()).searchParams.has('cursor')) { observedPage(); await nextPage }
    await route.fulfill({ json: { items: [item], nextCursor: 'prior_case_cursor' } })
  })
  const otherApi = `/api/cases/${otherCase}/evidence`
  await page.route(new RegExp(`${otherApi}(?:\\?.*)?$`), route => {
    expect(new URL(route.request().url()).searchParams.has('cursor')).toBe(false)
    return route.fulfill({ json: { items: [second], nextCursor: null } })
  })
  await go(page); await page.getByRole('button', { name: 'Next page', exact: true }).click(); await pageStarted
  await go(page, `/cases/${otherCase}/evidence`)
  await expect(page.getByRole('link', { name: second.originalFilename, exact: true })).toBeVisible()
  const deliveredPage = page.waitForResponse(response => new URL(response.url()).searchParams.get('cursor') === 'prior_case_cursor')
  releasePage(); expect(await (await deliveredPage).finished()).toBeNull()
  await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toHaveCount(0)
  await expect(page.getByRole('link', { name: second.originalFilename, exact: true })).toBeVisible()
})

test('evidence sign-out and account switching reject late successes errors and cursors', async ({ page }) => {
  await page.route('**/api/auth/me', route => {
    const username = Buffer.from(route.request().headers().authorization.slice(6), 'base64').toString().split(':')[0]
    return route.fulfill({ json: { id: username === 'second' ? secondId : id, username, roles: [{ authority: 'ROLE_AUDITOR' }] } })
  })
  for (const status of [200, 401]) {
    let release!: () => void; let observed!: () => void; let delivered!: () => void
    const pending = new Promise<void>(resolve => { release = resolve })
    const started = new Promise<void>(resolve => { observed = resolve })
    const done = new Promise<void>(resolve => { delivered = resolve })
    await page.route(listPattern, async route => {
      observed(); await pending
      await route.fulfill({ status, json: { items: [item], nextCursor: 'old_account_cursor' } }).catch(() => {})
      delivered()
    }, { times: 1 })
    await go(page); await started
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await expect(page).toHaveURL('/login')
    await expect(page.getByRole('navigation', { name: 'Evidence pages' })).toHaveCount(0)
    await signIn(page, 'second'); await go(page)
    await expect(page.getByRole('heading', { name: 'No published evidence' })).toBeVisible()
    release(); await done
    await expect(page).toHaveURL(listPath)
    await expect(page.locator('.identity-summary')).toContainText('second')
    await expect(page.getByRole('link', { name: item.originalFilename, exact: true })).toHaveCount(0)
    await expect(page.getByRole('button', { name: 'Next page', exact: true })).toBeDisabled()
    await away(page)
  }
})

test('evidence concealed cross-case denials and real proxy boundaries keep byte workflows unavailable', async ({ page, request }) => {
  await page.route(/\/api\/cases\/[0-9a-f-]{36}\/evidence(?:\/[0-9a-f-]{36})?(?:\?.*)?$/, route => route.fulfill({ status: 404, json: {} }))
  for (const path of [listPath, `/cases/${otherCase}/evidence/${id}`]) {
    await go(page, path); await expect(page.getByRole('alert')).toContainText('unavailable or you do not have access')
    await expect(page.getByText(item.originalFilename, { exact: true })).toHaveCount(0)
    await away(page)
  }
  await page.getByRole('button', { name: 'Local sign-out' }).click()
  await page.route('**/api/auth/me', route => route.fulfill({ json: { id, username: 'synthetic-admin', roles: [{ authority: 'ROLE_ADMIN' }] } }))
  await signIn(page); await go(page)
  await expect(page.getByRole('alert')).toContainText('unavailable or you do not have access')
  for (const path of [apiPath, `${apiPath}/${id}`]) for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) {
    if (path === apiPath && method === 'POST') continue // Stage 4B's exact upload route.
    expect((await request.fetch(path, { method })).status()).toBe(404)
  }
  for (const path of [`${apiPath}/${id}/download?x=1`, `${apiPath}/${id}/verify`, `${apiPath}/${id}/custody?after=-2`, `${apiPath}?limit=101`, `${apiPath}?limit=50&limit=50`, `${apiPath}?cursor=`, `${apiPath}/${id}?limit=50`]) {
    expect((await request.get(path)).status()).toBe(404)
  }
  await expect(page.locator('main img, main iframe, main object, input[type=file], a[download]')).toHaveCount(0)
})
