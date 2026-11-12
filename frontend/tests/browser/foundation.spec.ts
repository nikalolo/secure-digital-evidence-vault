import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

test.beforeEach(async ({ page }) => { await mockAuthentication(page) })

const casePath = '/cases/00000000-0000-0000-0000-000000000001'
const evidencePath = `${casePath}/evidence/00000000-0000-0000-0000-000000000002`
const routes = [
  ['/', 'Dashboard'], ['/login', 'Login'], ['/cases', 'Investigation cases'],
  ['/cases/new', 'Create case'], [casePath, 'Case details'],
  [`${casePath}/membership`, 'Membership grant'], [`${casePath}/evidence`, 'Evidence discovery'],
  [`${casePath}/evidence/upload`, 'Evidence upload'], [evidencePath, 'Evidence details'],
  [`${evidencePath}/custody`, 'Chain of custody'], ['/security', 'Security information'],
  ['/not-a-page', 'Page not found'],
]

test('every route supports direct entry, accessible landmarks, and honest placeholders', async ({ page }) => {
  const backendRequests: string[] = []
  page.on('request', request => {
    if (/\/(api|actuator)(\/|$)/.test(new URL(request.url()).pathname)) backendRequests.push(request.url())
  })
  for (const [path, title] of routes) {
    await page.goto(path)
    await expect(page).toHaveURL('/login')
    if (path !== '/login') { await signIn(page); await navigateWithinApp(page, path) }
    await expect(page.getByRole('heading', { level: 1, name: title, exact: true })).toBeVisible()
    await expect(page).toHaveTitle(`${title} | Evidence Vault`)
    await expect(page.getByRole('main')).toHaveCount(1)
    await expect(page.locator('.connection-badge')).toHaveText(path === '/login' ? 'Signed out' : 'Authenticated')
    await expect(page.locator('input[type="file"]')).toHaveCount(0)
    expect(await page.evaluate(() => ({ local: localStorage.length, session: sessionStorage.length }))).toEqual({ local: 0, session: 0 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
    expect(accessibility.violations, path).toEqual([])
  }
  expect(backendRequests.every(url => ['/api/auth/me', '/api/auth/csrf'].includes(new URL(url).pathname))).toBe(true)
})

test('navigation, active state, breadcrumbs, and browser history work', async ({ page }, testInfo) => {
  await page.goto('/')
  await signIn(page)
  if (testInfo.project.name === 'mobile') await page.getByRole('button', { name: 'Menu', exact: true }).click()
  await page.getByRole('navigation', { name: 'Primary navigation' }).filter({ visible: true }).getByRole('link', { name: 'Investigation cases' }).click()
  await expect(page).toHaveURL('/cases')
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused()
  await page.getByRole('link', { name: 'View case creation preview' }).click()
  await expect(page).toHaveURL('/cases/new')
  await page.goBack()
  await expect(page).toHaveURL('/cases')
  await navigateWithinApp(page, `${evidencePath}/custody`)
  await page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Evidence details', exact: true }).click()
  await expect(page).toHaveURL(evidencePath)
  await page.reload()
  await expect(page.getByRole('heading', { level: 1, name: 'Login' })).toBeVisible()
})

test('mobile dialog traps focus, closes with Escape, and restores focus', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/')
  await signIn(page)
  const trigger = page.getByRole('button', { name: 'Menu', exact: true })
  await trigger.click()
  const dialog = page.getByRole('dialog', { name: 'Navigation' })
  await expect(dialog).toBeVisible()
  await expect(page.getByRole('button', { name: 'Close menu' })).toBeFocused()
  await page.keyboard.press('Shift+Tab')
  await expect(dialog.getByRole('link', { name: 'Login' })).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.getByRole('button', { name: 'Close menu' })).toBeFocused()
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  await page.keyboard.press('Escape')
  await expect(dialog).not.toBeVisible()
  await expect(trigger).toBeFocused()
})

test('resizing an open mobile menu restores focus to desktop navigation', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/')
  await signIn(page)
  await page.getByRole('button', { name: 'Menu', exact: true }).click()
  await expect(page.getByRole('dialog', { name: 'Navigation' })).toBeVisible()
  await page.setViewportSize({ width: 1440, height: 1000 })
  await expect(page.getByRole('dialog', { name: 'Navigation' })).not.toBeVisible()
  const dashboard = page.locator('.sidebar nav').getByRole('link', { name: 'Dashboard', exact: true })
  await expect(dashboard).toBeVisible()
  await expect(dashboard).toBeFocused()
  await page.keyboard.press('Tab')
  await expect(page.locator('.sidebar nav').getByRole('link', { name: 'Investigation cases' })).toBeFocused()
})

test('skip link reaches main content and proxy rejects mutations and unsupported routes', async ({ page, request }) => {
  await page.goto('/')
  await page.getByRole('link', { name: 'Skip to main content' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('main')).toBeFocused()
  for (const path of ['/api/users', '/api/cases/not-a-uuid', '/actuator/env', '/actuator/health/db']) {
    expect((await request.get(path)).status()).toBe(404)
  }
  // The dev boundary must reject this before it can reach the backend.
  expect((await request.post('/api/cases', { data: {} })).status()).toBe(404)
  const deniedHost = await request.get('/', { headers: { Host: 'untrusted.invalid' } })
  expect(deniedHost.status()).toBe(403)
  const crossOrigin = await request.get('/', { headers: { Origin: 'https://untrusted.invalid' } })
  expect(crossOrigin.status()).toBe(403)
  expect(crossOrigin.headers()['access-control-allow-origin']).toBeUndefined()
})
