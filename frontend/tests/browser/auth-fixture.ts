import { expect, type Page } from '@playwright/test'

export async function mockAuthentication(page: Page) {
  await page.route('**/api/cases', route => route.fulfill({ json: [] }))
  await page.route(/\/api\/cases\/[0-9a-f-]{36}$/, route => route.fulfill({ status: 404, json: {} }))
  await page.route(/\/api\/cases\/[0-9a-f-]{36}\/evidence(?:\?.*)?$/, route => route.fulfill({ json: { items: [], nextCursor: null } }))
  await page.route(/\/api\/cases\/[0-9a-f-]{36}\/evidence\/[0-9a-f-]{36}$/, route => route.fulfill({ status: 404, json: {} }))
  await page.route(/\/api\/cases\/[0-9a-f-]{36}\/evidence\/[0-9a-f-]{36}\/custody(?:\?.*)?$/, route => route.fulfill({ status: 404 }))
  await page.route('**/api/auth/me', route => route.fulfill({ json: {
    id: '00000000-0000-0000-0000-000000000003', username: 'synthetic-user', roles: [{ authority: 'ROLE_INVESTIGATOR' }],
  } }))
  await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' } }))
}

export async function signIn(page: Page, username = 'synthetic-user') {
  await page.getByLabel('Username', { exact: true }).fill(username)
  await page.getByLabel('Password', { exact: true }).fill('synthetic-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.locator('.connection-badge')).toHaveText('Authenticated')
}

export async function navigateWithinApp(page: Page, path: string) {
  await page.evaluate(path => { history.pushState(null, '', path); window.dispatchEvent(new PopStateEvent('popstate')) }, path)
}
