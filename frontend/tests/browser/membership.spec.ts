import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, navigateWithinApp, signIn } from './auth-fixture'

const id = '00000000-0000-0000-0000-000000000011'
const userId = '00000000-0000-0000-0000-000000000022'
const actor = '00000000-0000-0000-0000-000000000003'
const path = `/api/cases/${id}/memberships`
const item = { id, title: 'Synthetic membership case', description: 'Synthetic description', responsibleInvestigator: actor, createdBy: actor, createdAt: '2026-11-13T09:00:00Z' }
const membership = { caseId: id, userId, responsibility: 'ANALYST', active: true, assignedBy: actor, assignedAt: item.createdAt }
const submit = (page: Page) => page.getByRole('button', { name: 'Grant membership', exact: true })
const target = (page: Page) => page.getByLabel('Target user UUID (required)', { exact: true })
const role = (page: Page) => page.getByLabel('Responsibility (required)', { exact: true })
async function fill(page: Page) { await target(page).fill(userId); await role(page).selectOption('ANALYST') }
async function accessible(page: Page) {
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
}
test.beforeEach(async ({ page }) => {
  await mockAuthentication(page)
  await page.route(`**/api/cases/${id}`, route => route.fulfill({ json: item }))
  await page.goto('/login'); await signIn(page)
  await navigateWithinApp(page, `/cases/${id}`)
  await expect(submit(page)).toBeVisible()
})

test('membership keyboard success confirms exact grant with fresh CSRF and mobile accessibility', async ({ page }) => {
  let posts = 0
  let fresh = false
  await page.route('**/api/auth/csrf', route => { fresh = true; return route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-fresh-token' } }) })
  await page.route(`**${path}`, route => {
    posts++
    expect(fresh).toBe(true)
    expect(route.request().method()).toBe('POST')
    expect(route.request().postDataJSON()).toEqual({ userId, responsibility: 'ANALYST' })
    expect(route.request().headers()['x-csrf-token']).toBe('synthetic-fresh-token')
    expect(route.request().headers().authorization).toMatch(/^Basic /)
    return route.fulfill({ status: 201, json: membership })
  })
  await accessible(page)
  await expect(page.getByText('This action grants access to potentially sensitive case evidence.', { exact: false })).toBeVisible()
  await fill(page)
  expect(posts).toBe(0)
  await target(page).focus(); await page.keyboard.press('Tab'); await expect(role(page)).toBeFocused()
  await page.keyboard.press('Tab'); await expect(submit(page)).toBeFocused(); await page.keyboard.press('Enter')
  await expect(page.getByRole('status')).toContainText(`Membership granted: ${userId} as ANALYST.`)
  await expect(page).toHaveURL(`/cases/${id}`)
  await accessible(page)
  expect(posts).toBe(1)
  expect(await page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length, dbs: (await indexedDB.databases()).length }))).toEqual({ local: 0, session: 0, dbs: 0 })
  await navigateWithinApp(page, `/cases/${id}/membership`)
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Membership grant')
  await expect(target(page)).toHaveValue('')
  await expect(submit(page)).toBeEnabled()
  expect(posts).toBe(1)
  await page.getByRole('link', { name: 'Return to cases' }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Investigation cases')
})

test('membership invalid UUID and missing responsibility focus accessible errors without POST', async ({ page }) => {
  let posts = 0
  await page.route(`**${path}`, route => { posts++; return route.fulfill({ status: 400 }) })
  await submit(page).click()
  await expect(target(page)).toBeFocused()
  await expect(page.locator('#membership-user-error')).toContainText('UUID')
  await expect(page.locator('#membership-role-error')).toContainText('supported responsibility')
  await target(page).fill('synthetic-user'); await submit(page).click()
  await expect(target(page)).toBeFocused()
  await target(page).fill(userId); await submit(page).click(); await expect(role(page)).toBeFocused()
  expect(await role(page).locator('option').allTextContents()).toEqual(['Choose responsibility', 'MANAGER', 'INVESTIGATOR', 'ANALYST', 'AUDITOR'])
  await accessible(page)
  expect(posts).toBe(0)
})

test('membership pending CSRF and POST prevent double submission and discard unmounted results', async ({ page }) => {
  let releaseCsrf!: () => void
  const csrf = new Promise<void>(resolve => { releaseCsrf = resolve })
  await page.route('**/api/auth/csrf', async route => { await csrf; await route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-fresh' } }) })
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  let posts = 0
  await page.route(`**${path}`, async route => { posts++; await pending; await route.fulfill({ status: 201, json: membership }) })
  await fill(page); await submit(page).dblclick()
  await expect(page.getByRole('button', { name: 'Granting membership…' })).toBeDisabled()
  await target(page).press('Enter'); expect(posts).toBe(0)
  releaseCsrf(); await expect.poll(() => posts).toBe(1)
  await target(page).press('Enter'); await accessible(page)
  await navigateWithinApp(page, '/cases')
  const delivered = page.waitForResponse(response => new URL(response.url()).pathname === path)
  release(); expect(await (await delivered).finished()).toBeNull()
  await expect(page).toHaveURL('/cases')
  await navigateWithinApp(page, `/cases/${id}`)
  await expect(target(page)).toHaveValue('')
  await expect(page.getByRole('status')).not.toContainText('Membership granted:')
  expect(posts).toBe(1)
})

test('membership safely handles validation permission CSRF duplicate missing server network and uncertain results', async ({ page }) => {
  for (const status of [400, 403, 404, 409, 500, 503, 0, 200, 201, 401]) {
    let posts = 0
    await page.route(`**${path}`, route => { posts++; return status === 0 ? route.abort('failed') : route.fulfill({ status, json: { detail: 'synthetic-private-detail' } }) })
    await fill(page); await submit(page).click()
    if (status === 401) {
      await expect(page).toHaveURL('/login'); await expect(page.locator('.identity-summary')).toHaveCount(0)
    } else {
      const alert = page.getByRole('alert')
      await expect(alert).not.toBeEmpty()
      if ([500, 503, 0, 200, 201].includes(status)) await expect(alert).toContainText('may already have been granted')
      if (status === 403) await expect(alert).toContainText('permission or CSRF session')
      if (status === 409) await expect(alert).toContainText('possibly inactive')
      await expect(page.getByRole('status')).not.toContainText('Membership granted:')
      await expect(submit(page)).toBeEnabled()
    }
    expect(posts).toBe(1)
    await expect(page.getByText('synthetic-private-detail')).toHaveCount(0)
    await page.unroute(`**${path}`)
  }
})

test('membership failed CSRF bootstrap blocks POST and noninvestigators have no grant form', async ({ page }) => {
  let posts = 0
  await page.route(`**${path}`, route => { posts++; return route.fulfill({ status: 201, json: membership }) })
  await page.route('**/api/auth/csrf', route => route.fulfill({ status: 403, json: {} }))
  await fill(page); await submit(page).click()
  await expect(page.getByRole('alert')).toContainText('permission or CSRF session')
  await page.unroute('**/api/auth/csrf')
  await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' } }))
  for (const responsibility of ['ADMIN', 'ANALYST', 'AUDITOR']) {
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await page.route('**/api/auth/me', route => route.fulfill({ json: { id: actor, username: 'synthetic-user', roles: [{ authority: `ROLE_${responsibility}` }] } }))
    await signIn(page); await navigateWithinApp(page, `/cases/${id}`)
    await expect(page.getByText('Membership grants require an active INVESTIGATOR with MANAGER membership in this case.')).toBeVisible()
    await expect(submit(page)).toHaveCount(0)
  }
  expect(posts).toBe(0)
})

test('membership sign-out and account switch reject stale POST successes and unauthorized errors', async ({ page }) => {
  for (const status of [201, 401]) {
    let release!: () => void
    let observed!: () => void
    let delivered!: () => void
    const pending = new Promise<void>(resolve => { release = resolve })
    const started = new Promise<void>(resolve => { observed = resolve })
    const done = new Promise<void>(resolve => { delivered = resolve })
    await page.route(`**${path}`, async route => { observed(); await pending; await route.fulfill({ status, json: membership }).catch(() => {}); delivered() })
    await fill(page); await submit(page).click(); await started
    await page.getByRole('button', { name: 'Local sign-out' }).click()
    await expect(page).toHaveURL('/login'); await expect(target(page)).toHaveCount(0)
    if (status === 401) { await signIn(page, 'synthetic-second'); await navigateWithinApp(page, `/cases/${id}`); await expect(target(page)).toHaveValue('') }
    release(); await done
    await expect(page).toHaveURL(status === 201 ? '/login' : `/cases/${id}`)
    await expect(page.getByText(`Membership granted: ${userId} as ANALYST.`)).toHaveCount(0)
    if (status === 201) { await signIn(page); await navigateWithinApp(page, `/cases/${id}`) }
    await page.unroute(`**${path}`)
  }
})
