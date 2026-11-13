import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

const id = '00000000-0000-0000-0000-000000000001'
const otherId = '00000000-0000-0000-0000-000000000002'
const casePath = `/cases/${id}`
const apiPath = `/api${casePath}`
const item = { id, title: 'Synthetic Alpha investigation', description: `Synthetic description\nPreserved second line <script>text only</script>\n${'synthetic'.repeat(400)}`,
  responsibleInvestigator: otherId, createdBy: id, createdAt: '2026-11-13T09:00:00Z' }

test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.goto('/login')
  await signIn(page)
})

async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}

test('case listing and details support keyboard navigation mobile layout and accessible fields', async ({ page }) => {
  const requests: string[] = []
  await page.route('**/api/cases', route => { requests.push(route.request().method()); return route.fulfill({ json: [item] }) })
  await page.route(`**${apiPath}`, route => { requests.push(route.request().method()); return route.fulfill({ json: item }) })
  await navigateWithinApp(page, '/cases')
  const link = page.getByRole('link', { name: item.title, exact: true })
  await expect(link).toBeVisible()
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused()
  await accessible(page)
  await link.focus()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(casePath)
  await expect(page.getByRole('heading', { level: 1, name: 'Case details' })).toBeFocused()
  const details = page.getByRole('region', { name: item.title })
  await expect(details.getByText(item.description, { exact: true })).toBeVisible()
  await expect(details.locator('dd')).toHaveText([id, item.description, otherId, id, '2026-11-13 09:00:00.000 UTC'])
  await expect(page.locator('.case-description script')).toHaveCount(0)
  await accessible(page)
  await page.getByRole('link', { name: 'Return to cases' }).focus()
  await page.keyboard.press('Enter')
  await expect(link).toBeVisible()
  // Development Strict Mode replays each mount effect; neither path mutates data.
  expect(requests).toEqual(['GET', 'GET', 'GET', 'GET', 'GET', 'GET'])
  expect(await page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length,
    databases: (await indexedDB.databases()).length }))).toEqual({ local: 0, session: 0, databases: 0 })
})

test('case loading empty results and the nonpaginated 100-case limit are explicit', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  await page.route('**/api/cases', async route => { await pending; await route.fulfill({ json: [] }) })
  await navigateWithinApp(page, '/cases')
  await expect(page.getByRole('status')).toContainText('Loading cases')
  await accessible(page)
  release()
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  await accessible(page)
  await navigateWithinApp(page, '/')
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible()
  const calls: string[] = []
  await page.route('**/api/cases', route => {
    calls.push(route.request().url())
    return route.fulfill({ json: Array.from({ length: 100 }, (_, index) => ({ ...item,
      id: `00000000-0000-0000-0000-${String(index + 1).padStart(12, '0')}`, title: `Synthetic case ${index + 1}` })) })
  })
  await navigateWithinApp(page, '/cases')
  await expect(page.getByRole('list', { name: 'Accessible cases' }).getByRole('listitem')).toHaveCount(100)
  await expect(page.getByRole('status')).toContainText('Additional authorized cases may exist')
  await expect(page.getByText('Pagination and a total count are not available.', { exact: false })).toBeVisible()
  await expect(page.getByRole('button', { name: /next|previous|load more/i })).toHaveCount(0)
  expect(calls).toHaveLength(2)
  expect(new URL(calls[0]).search).toBe('')
})

test('case list and details handle 401 403 404 server and network failures safely', async ({ page }) => {
  for (const path of ['/cases', casePath]) {
    for (const status of [403, 404, 500, 0, 401]) {
      const target = `/api${path}`
      await page.route(`**${target}`, route => status === 0 ? route.abort('failed') :
        route.fulfill({ status, headers: status === 401 ? { 'WWW-Authenticate': 'Basic realm="Realm"' } : {},
          json: { detail: 'synthetic-private-detail' } }))
      await navigateWithinApp(page, path)
      if (status === 401) {
        await expect(page).toHaveURL('/login')
        await expect(page.locator('.identity-summary')).toHaveCount(0)
        await signIn(page)
      } else {
        await expect(page.getByRole('alert')).toContainText(status === 403 ? 'The request was denied.' : status === 404
          ? 'This case is unavailable or you do not have access.' : 'Unable to complete the request.')
        await expect(page.getByRole('alert')).not.toContainText('synthetic-private-detail')
        await accessible(page)
        await navigateWithinApp(page, '/')
        await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible()
      }
    }
  }
})

test('case retry rechecks server access and malformed identifiers never send a request', async ({ page }) => {
  let calls = 0
  await page.route(`**${apiPath}`, route => route.fulfill(++calls <= 2 ? { status: 503, json: {} } : { json: item }))
  await navigateWithinApp(page, casePath)
  await expect(page.getByRole('alert')).toBeVisible()
  await page.getByRole('button', { name: 'Try again' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('region', { name: item.title })).toBeVisible()
  expect(calls).toBe(3)
  const requests: string[] = []
  page.on('request', request => { if (new URL(request.url()).pathname.startsWith('/api/cases')) requests.push(request.url()) })
  await navigateWithinApp(page, '/cases/invalid-id')
  await expect(page.getByRole('alert')).toContainText('This case is unavailable or you do not have access.')
  expect(requests).toEqual([])
})

test('late case detail responses cannot replace a newer route or revive an unmounted list', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  await page.route(`**${apiPath}`, async route => { await pending; await route.fulfill({ json: item }).catch(() => {}) })
  const request = page.waitForRequest(`**${apiPath}`)
  await navigateWithinApp(page, casePath)
  await request
  await page.route(`**/api/cases/${otherId}`, route => route.fulfill({ json: { ...item, id: otherId, title: 'Synthetic Beta investigation' } }))
  await navigateWithinApp(page, `/cases/${otherId}`)
  await expect(page.getByRole('heading', { name: 'Synthetic Beta investigation' })).toBeVisible()
  const response = page.waitForResponse(`**${apiPath}`)
  release()
  await response
  await expect(page.getByRole('heading', { name: item.title })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Synthetic Beta investigation' })).toBeVisible()
  let releaseList!: () => void
  const listPending = new Promise<void>(resolve => { releaseList = resolve })
  await page.route('**/api/cases', async route => { await listPending; await route.fulfill({ json: [item] }) })
  const listRequest = page.waitForRequest('**/api/cases')
  await navigateWithinApp(page, '/cases')
  await listRequest
  await navigateWithinApp(page, '/')
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeVisible()
  const listResponse = page.waitForResponse('**/api/cases')
  releaseList()
  await listResponse
  await expect(page.getByText(item.title, { exact: true })).toHaveCount(0)
})

test('sign-out during pending case reads clears all case state and rejects late responses', async ({ page }) => {
  for (const path of ['/cases', casePath]) {
    let release!: () => void
    const pending = new Promise<void>(resolve => { release = resolve })
    const target = `/api${path}`
    await page.route(`**${target}`, async route => { await pending; await route.fulfill({ json: path === '/cases' ? [item] : item }).catch(() => {}) })
    const request = page.waitForRequest(`**${target}`)
    await navigateWithinApp(page, path)
    await request
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await expect(page).toHaveURL('/login')
    release()
    await page.route(`**${target}`, route => route.fulfill(path === '/cases' ? { json: [] } : { status: 404, json: {} }))
    await expect(page.getByText(item.title, { exact: true })).toHaveCount(0)
    await signIn(page)
    await navigateWithinApp(page, path)
    await expect(page.getByText(item.title, { exact: true })).toHaveCount(0)
    await navigateWithinApp(page, '/')
  }
})

test('account switching during case requests and after loaded data prevents cross-account leakage', async ({ page }) => {
  for (const path of ['/cases', casePath]) {
    for (const status of [200, 401]) {
      let release!: () => void
      const pending = new Promise<void>(resolve => { release = resolve })
      const target = `/api${path}`
      await page.route(`**${target}`, async route => { await pending; await route.fulfill({ status, json: path === '/cases' ? [item] : item }).catch(() => {}) })
      const request = page.waitForRequest(`**${target}`)
      await navigateWithinApp(page, path)
      await request
      await page.getByRole('button', { name: 'Local sign-out' }).click()
      await expect(page).toHaveURL('/login')
      await page.route('**/api/auth/me', route => route.fulfill({ json: {
        id: otherId, username: 'synthetic-second', roles: [{ authority: 'ROLE_ANALYST' }],
      } }))
      await signIn(page, 'synthetic-second')
      await page.route(`**${target}`, route => route.fulfill({ json: path === '/cases' ? [{ ...item, title: 'Synthetic second account' }] : { ...item, title: 'Synthetic second account' } }))
      await navigateWithinApp(page, path)
      await expect(page.getByText('Synthetic second account', { exact: true })).toBeVisible()
      release()
      await expect(page.getByText(item.title, { exact: true })).toHaveCount(0)
      await expect(page.locator('.identity-summary')).toContainText('synthetic-second')
      await expect(page.getByText('Synthetic second account', { exact: true })).toBeVisible()
      await page.getByRole('button', { name: 'Local sign-out' }).click()
      await expect(page.getByText('Synthetic second account', { exact: true })).toHaveCount(0)
      await mockAuthentication(page)
      await signIn(page)
    }
  }
})
