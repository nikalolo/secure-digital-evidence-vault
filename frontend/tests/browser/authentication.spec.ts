import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

test('protected routes and refresh require explicit credentials without persistence', async ({ page, context }) => {
  const requests: string[] = []
  page.on('request', request => { if (request.url().includes('/api/')) requests.push(new URL(request.url()).pathname) })
  await mockAuthentication(page)
  await page.goto('/cases/private-case/evidence')
  await expect(page).toHaveURL('/login')
  expect(requests).toEqual([])
  await signIn(page)
  await expect(page.locator('.identity-summary')).toHaveText('synthetic-user · INVESTIGATOR')
  expect(requests).toEqual(['/api/auth/me', '/api/auth/csrf'])
  await expect(page.locator('input[type="password"]')).toHaveCount(0)
  await navigateWithinApp(page, '/cases')
  await expect(page.getByRole('heading', { name: 'Investigation cases', exact: true })).toBeVisible()
  expect(await page.evaluate(async () => ({ local: localStorage.length, session: sessionStorage.length,
    databases: (await indexedDB.databases()).length, cookies: document.cookie }))).toEqual({ local: 0, session: 0, databases: 0, cookies: '' })
  expect(await context.cookies()).toEqual([])
  await expect(page.getByRole('heading', { name: 'No accessible cases' })).toBeVisible()
  const beforeReload = [...requests]
  expect(beforeReload).toEqual(['/api/auth/me', '/api/auth/csrf', '/api/cases', '/api/cases'])
  await page.reload()
  await expect(page).toHaveURL('/login')
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('')
  expect(requests).toEqual(beforeReload)
})

test('keyboard login and safe failure feedback are accessible', async ({ page }) => {
  await page.route('**/api/auth/me', route => route.fulfill({ status: 401, headers: { 'WWW-Authenticate': 'Basic realm="Realm"' }, json: { private: 'synthetic-private-detail' } }))
  await page.goto('/login')
  const user = page.getByLabel('Username', { exact: true })
  const password = page.getByLabel('Password', { exact: true })
  await user.focus()
  await page.keyboard.type('synthetic-user')
  await page.keyboard.press('Tab')
  await expect(password).toBeFocused()
  await page.keyboard.type('synthetic-wrong')
  await page.keyboard.press('Enter')
  const alert = page.getByRole('alert')
  await expect(alert).toHaveText('Sign-in failed. Check your credentials and try again.')
  await expect(alert).toBeFocused()
  await expect(password).toHaveValue('')
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  await mockAuthentication(page)
  await signIn(page)
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toBeFocused()
})

test('server and network failures do not reveal response details', async ({ page }) => {
  await page.goto('/login')
  for (const mode of ['server', 'network'] as const) {
    await page.route('**/api/auth/me', route => mode === 'server'
      ? route.fulfill({ status: 500, json: { detail: 'synthetic-private-detail' } }) : route.abort('failed'))
    await page.getByLabel('Username', { exact: true }).fill('synthetic-user')
    await page.getByLabel('Password', { exact: true }).fill('synthetic-password')
    await page.getByRole('button', { name: 'Sign in', exact: true }).click()
    await expect(page.getByRole('alert')).toHaveText('Unable to complete the request. Check your connection or try again later.')
    await expect(page.locator('.connection-badge')).toHaveText('Signed out')
    await expect(page.getByLabel('Password', { exact: true })).toHaveValue('')
    await page.unroute('**/api/auth/me')
  }
})

test('local sign-out clears identity and prevents back navigation from exposing protected screens', async ({ page }) => {
  await mockAuthentication(page)
  await page.goto('/login')
  await signIn(page)
  await navigateWithinApp(page, '/cases')
  await page.getByRole('button', { name: 'Local sign-out', exact: true }).click()
  await expect(page).toHaveURL('/login')
  await expect(page.locator('.identity-summary')).toHaveCount(0)
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('')
  await page.goBack()
  await expect(page).toHaveURL('/login')
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toHaveCount(0)
  await expect(page.getByText(/Local sign-out does not invalidate/)).toBeVisible()
})

test('CSRF bootstrap gates protected screens and cancelled sign-in rejects late identity', async ({ page }) => {
  let release!: () => void
  const pending = new Promise<void>(resolve => { release = resolve })
  await mockAuthentication(page)
  await page.route('**/api/auth/csrf', async route => {
    await pending
    await route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-delayed-token' } }).catch(() => {})
  })
  await page.goto('/login')
  await page.getByLabel('Username', { exact: true }).fill('synthetic-user')
  await page.getByLabel('Password', { exact: true }).fill('synthetic-password')
  const request = page.waitForRequest('**/api/auth/csrf')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await request
  await expect(page.getByRole('heading', { name: 'Dashboard', exact: true })).toHaveCount(0)
  await page.getByRole('button', { name: 'Cancel sign-in', exact: true }).click()
  release()
  await page.unroute('**/api/auth/csrf')
  await expect(page).toHaveURL('/login')
  await expect(page.locator('.connection-badge')).toHaveText('Signed out')
  await page.route('**/api/auth/csrf', route => route.fulfill({ status: 403, json: {} }))
  await page.getByLabel('Password', { exact: true }).fill('synthetic-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.getByRole('alert')).toHaveText('The request was denied. Check your access before trying again.')
  await expect(page.locator('.identity-summary')).toHaveCount(0)
})
