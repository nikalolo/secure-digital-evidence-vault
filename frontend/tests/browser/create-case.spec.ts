import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, navigateWithinApp, signIn } from './auth-fixture'

const id = '00000000-0000-0000-0000-000000000011'
const item = { id, title: 'Synthetic <script>case</script>', description: 'Synthetic description',
  responsibleInvestigator: id, createdBy: id, createdAt: '2026-11-13T09:00:00Z' }
const submit = (page: Page) => page.getByRole('button', { name: 'Create case', exact: true })
async function fill(page: Page) {
  await page.getByLabel('Title (required)', { exact: true }).fill(item.title)
  await page.getByLabel('Description', { exact: true }).fill(item.description)
}
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.goto('/login')
  await signIn(page)
  await navigateWithinApp(page, '/cases/new')
})

test('creation keyboard success navigates to confirmed details and refreshes discovery accessibly on mobile', async ({ page }) => {
  let created = false
  let posts = 0
  let fresh = false
  await page.route('**/api/auth/csrf', route => { fresh = true; return route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-fresh-token' } }) })
  await page.route('**/api/cases', route => {
    if (route.request().method() === 'POST') {
      posts++
      expect(fresh).toBe(true)
      expect(route.request().postDataJSON()).toEqual({ title: item.title, description: item.description })
      expect(route.request().headers()['x-csrf-token']).toBe('synthetic-fresh-token')
      expect(route.request().headers().authorization).toMatch(/^Basic /)
      created = true
      return route.fulfill({ status: 201, headers: { Location: `/api/cases/${id}` }, json: item })
    }
    return route.fulfill({ json: created ? [item] : [] })
  })
  await page.route(`**/api/cases/${id}`, route => route.fulfill({ json: item }))
  await accessible(page)
  await fill(page)
  await page.getByLabel('Title (required)', { exact: true }).focus()
  await page.keyboard.press('Tab')
  await expect(page.getByLabel('Description', { exact: true })).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(submit(page)).toBeFocused()
  await page.keyboard.press('Enter')
  await expect(page).toHaveURL(`/cases/${id}`)
  await expect(page.getByRole('status').filter({ hasText: 'Case created successfully.' })).toHaveText('Case created successfully.')
  await expect(page.getByRole('region', { name: item.title })).toContainText(item.description)
  await expect(page.locator('main script')).toHaveCount(0)
  await accessible(page)
  await page.getByRole('link', { name: 'Return to cases' }).click()
  await expect(page.getByRole('link', { name: item.title, exact: true })).toBeVisible()
  expect(posts).toBe(1)
  expect(await page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length, dbs: (await indexedDB.databases()).length }))).toEqual({ local: 0, session: 0, dbs: 0 })
})

test('creation missing invalid and long fields have accessible feedback without extra business rules', async ({ page }) => {
  let posts = 0
  await page.route('**/api/cases', route => { posts++; return route.fulfill({ status: 400, json: {} }) })
  await submit(page).click()
  await expect(page.getByRole('alert')).toHaveText('Check the highlighted fields.')
  await expect(page.getByLabel('Title (required)', { exact: true })).toBeFocused()
  await expect(page.locator('#title-error')).toHaveText('Enter a title.')
  await page.getByLabel('Title (required)', { exact: true }).fill('x'.repeat(201))
  await page.getByLabel('Description', { exact: true }).fill('x'.repeat(4001))
  await submit(page).click()
  await expect(page.locator('#title-error')).toContainText('200')
  await expect(page.locator('#description-error')).toContainText('4,000')
  await accessible(page)
  expect(posts).toBe(0)
  await page.getByLabel('Title (required)', { exact: true }).fill('x'.repeat(200))
  await page.getByLabel('Description', { exact: true }).fill('x'.repeat(4000))
  await accessible(page)
  await submit(page).click()
  await expect(page.getByRole('alert')).toContainText('server rejected')
  await page.getByLabel('Description', { exact: true }).fill('')
  await submit(page).click()
  await expect(page.getByRole('alert')).toContainText('server rejected')
  expect(posts).toBe(2)
})

test('creation pending submission prevents duplicates and unmounted responses cannot navigate', async ({ page }) => {
  let releaseCsrf!: () => void
  const csrfPending = new Promise<void>(resolve => { releaseCsrf = resolve })
  await page.route('**/api/auth/csrf', async route => {
    await csrfPending
    await route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-fresh-token' } })
  })
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  let posts = 0
  await page.route('**/api/cases', async route => {
    if (route.request().method() !== 'POST') return route.fallback()
    posts++
    await pending
    await route.fulfill({ status: 201, json: item })
  })
  await fill(page)
  await submit(page).dblclick()
  await expect(page.getByRole('status')).toContainText('Waiting for server confirmation')
  await expect(page.getByRole('button', { name: 'Creating case…' })).toBeDisabled()
  await page.getByLabel('Title (required)', { exact: true }).press('Enter')
  // A pending form can still be waiting for CSRF, before the POST is sent.
  expect(posts).toBe(0)
  releaseCsrf()
  await expect.poll(() => posts).toBe(1)
  await expect(page.getByRole('button', { name: 'Creating case…' })).toBeDisabled()
  await page.getByLabel('Title (required)', { exact: true }).press('Enter')
  await accessible(page)
  await page.getByRole('link', { name: 'Return to cases' }).click()
  // The Link schedules a React transition; click completion alone does not prove unmount.
  // Keep the POST pending until the destination is rendered and the creation form is gone.
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Investigation cases')
  await expect(page.getByRole('region', { name: 'Case creation', exact: true })).toHaveCount(0)
  const delivered = page.waitForResponse(response => new URL(response.url()).pathname === '/api/cases' && response.request().method() === 'POST')
  release()
  const response = await delivered
  expect(response.status()).toBe(201)
  expect(await response.finished()).toBeNull()
  await expect(page).toHaveURL('/cases')
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Investigation cases')
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  await expect(page.getByRole('region', { name: item.title })).toHaveCount(0)
  expect(posts).toBe(1)
})

test('creation handles permission CSRF validation conflict server network and malformed outcomes without retry', async ({ page }) => {
  for (const status of [400, 403, 404, 409, 500, 0, 200, 201, 401]) {
    let posts = 0
    await page.route('**/api/cases', route => {
      posts++
      return status === 0 ? route.abort('failed') : route.fulfill({ status, json: { detail: 'synthetic-private-detail' } })
    })
    await fill(page)
    await submit(page).click()
    if (status === 401) {
      await expect(page).toHaveURL('/login')
      await expect(page.locator('.identity-summary')).toHaveCount(0)
    } else {
      const alert = page.getByRole('alert')
      await expect(alert).not.toBeEmpty()
      if ([500, 0, 200, 201].includes(status)) await expect(alert).toContainText('may already have been created')
      if (status === 403) await expect(alert).toContainText('permission or CSRF session')
      await expect(page).toHaveURL('/cases/new')
      await expect(submit(page)).toBeEnabled()
      await expect(page.getByRole('link', { name: 'Check your cases' })).toBeVisible()
    }
    await expect(page.getByText('synthetic-private-detail')).toHaveCount(0)
    expect(posts).toBe(1)
    await page.unroute('**/api/cases')
  }
})

test('creation CSRF refresh failure blocks POST and noninvestigators cannot use the form', async ({ page }) => {
  let posts = 0
  await page.route('**/api/cases', route => { posts++; return route.fulfill({ status: 201, json: item }) })
  await page.route('**/api/auth/csrf', route => route.fulfill({ status: 403, json: {} }))
  await fill(page)
  await submit(page).click()
  await expect(page.getByRole('alert')).toContainText('permission or CSRF session')
  expect(posts).toBe(0)
  await page.unroute('**/api/auth/csrf')
  await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' } }))
  for (const role of ['ADMIN', 'ANALYST', 'AUDITOR']) {
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await page.route('**/api/auth/me', route => route.fulfill({ json: { id, username: 'synthetic-user', roles: [{ authority: `ROLE_${role}` }] } }))
    await signIn(page)
    await navigateWithinApp(page, '/cases/new')
    await expect(page.getByRole('alert')).toContainText('Your account cannot create cases')
    await expect(submit(page)).toHaveCount(0)
  }
  expect(posts).toBe(0)
})

test('creation sign-out and account switch reject late POST success and unauthorized responses', async ({ page }) => {
  for (const status of [201, 401]) {
    let release!: () => void
    let observed!: () => void
    const pending = new Promise<void>(resolve => { release = resolve })
    const started = new Promise<void>(resolve => { observed = resolve })
    let delivered!: () => void
    const done = new Promise<void>(resolve => { delivered = resolve })
    await page.route('**/api/cases', async route => {
      observed(); await pending
      await route.fulfill({ status, json: item }).catch(() => {})
      delivered()
    })
    await fill(page)
    await submit(page).click()
    await started
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await expect(page).toHaveURL('/login')
    await expect(page.locator('#case-title-input')).toHaveCount(0)
    if (status === 401) {
      await signIn(page, 'synthetic-second')
      await navigateWithinApp(page, '/cases/new')
      await expect(page.getByLabel('Title (required)', { exact: true })).toHaveValue('')
    }
    release(); await done
    await expect(page).toHaveURL(status === 201 ? '/login' : '/cases/new')
    await expect(page.getByText(item.title, { exact: true })).toHaveCount(0)
    if (status === 201) { await signIn(page); await navigateWithinApp(page, '/cases/new') }
    await page.unroute('**/api/cases')
  }
})
