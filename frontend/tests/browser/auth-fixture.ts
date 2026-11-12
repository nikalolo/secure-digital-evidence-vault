import { expect, type Page } from '@playwright/test'

export async function mockAuthentication(page: Page) {
  await page.route('**/api/auth/me', route => route.fulfill({ json: {
    id: '00000000-0000-0000-0000-000000000003', username: 'synthetic-user', roles: [{ authority: 'ROLE_INVESTIGATOR' }],
  } }))
  await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' } }))
}

export async function signIn(page: Page) {
  await page.getByLabel('Username', { exact: true }).fill('synthetic-user')
  await page.getByLabel('Password', { exact: true }).fill('synthetic-password')
  await page.getByRole('button', { name: 'Sign in', exact: true }).click()
  await expect(page.locator('.connection-badge')).toHaveText('Authenticated')
}

export async function navigateWithinApp(page: Page, path: string) {
  await page.evaluate(path => { history.pushState(null, '', path); window.dispatchEvent(new PopStateEvent('popstate')) }, path)
}
