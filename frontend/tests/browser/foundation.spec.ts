import { test, expect } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { connect, type OutgoingHttpHeaders } from 'node:http2'
import { mockAuthentication, signIn, navigateWithinApp } from './auth-fixture'

test.beforeEach(async ({ page }) => { await mockAuthentication(page) })

test('real HTTPS HTTP2 requests validate Host authority and Origin independently', async () => {
  // The existing isolated harness supplies a self-signed test certificate.
  const client = connect('https://127.0.0.1:5173', { rejectUnauthorized: false })
  try {
    const cases: [OutgoingHttpHeaders, number][] = [
      [{ ':authority': '127.0.0.1:5173' }, 200],
      [{ ':authority': '127.0.0.1:5173', host: '127.0.0.1:5173', origin: 'https://127.0.0.1:5173' }, 200],
      [{ ':authority': 'untrusted.invalid', host: '127.0.0.1:5173' }, 403],
      [{ ':authority': '127.0.0.1:5173', host: 'untrusted.invalid' }, 403],
      [{ ':authority': 'untrusted.invalid' }, 403],
      [{ ':authority': '127.0.0.1:5173', origin: 'https://untrusted.invalid' }, 403],
      [{ ':authority': '127.0.0.1:5173', host: 'localhost:5173' }, 403],
      [{ ':authority': '127.0.0.1:5173', ':path': '/api/cases/', ':method': 'POST' }, 404],
      [{ ':authority': '127.0.0.1:5173', ':path': '/api/cases/00000000-0000-0000-0000-000000000001/evidence?limit=101' }, 404],
    ]
    for (const [headers, expected] of cases) {
      const response = await new Promise<import('node:http2').IncomingHttpHeaders>((resolve, reject) => {
        const request = client.request({ ':path': '/', ...headers })
        let received: import('node:http2').IncomingHttpHeaders
        request.on('response', headers => { received = headers })
        request.on('error', reject)
        request.on('end', () => resolve(received))
        request.setTimeout(5000, () => request.destroy(new Error('HTTP2 boundary request timed out')))
        request.resume()
        request.end()
      })
      expect(response[':status']).toBe(expected)
      expect(response['access-control-allow-origin']).toBeUndefined()
    }
  } finally {
    await new Promise<void>(resolve => { client.once('close', resolve); client.destroy() })
  }
})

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
    await expect(page.locator('input[type="file"]')).toHaveCount(path.endsWith('/evidence/upload') ? 1 : 0)
    expect(await page.evaluate(() => ({ local: localStorage.length, session: sessionStorage.length }))).toEqual({ local: 0, session: 0 })
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    const accessibility = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()
    expect(accessibility.violations, path).toEqual([])
  }
  expect(backendRequests.every(url => ['/api/auth/me', '/api/auth/csrf', '/api/cases', casePath.replace('/cases', '/api/cases'), `${casePath.replace('/cases', '/api/cases')}/evidence`, evidencePath.replace('/cases', '/api/cases'), `${evidencePath.replace('/cases', '/api/cases')}/custody`].includes(new URL(url).pathname))).toBe(true)
})

test('navigation, active state, breadcrumbs, and browser history work', async ({ page }, testInfo) => {
  await page.goto('/')
  await signIn(page)
  if (testInfo.project.name === 'mobile') await page.getByRole('button', { name: 'Menu', exact: true }).click()
  await page.getByRole('navigation', { name: 'Primary navigation' }).filter({ visible: true }).getByRole('link', { name: 'Investigation cases' }).click()
  await expect(page).toHaveURL('/cases')
  await expect(page.getByRole('heading', { level: 1 })).toBeFocused()
  await page.getByRole('navigation', { name: 'Breadcrumb' }).getByRole('link', { name: 'Workspace' }).click()
  await expect(page).toHaveURL('/')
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
  // Finish the signed-out redirect and route focus before testing user focus.
  await expect(page).toHaveURL('/login')
  await expect(page.getByRole('heading', { level: 1, name: 'Login', exact: true })).toBeFocused()
  await page.getByRole('link', { name: 'Skip to main content' }).focus()
  await page.keyboard.press('Enter')
  await expect(page.getByRole('main')).toBeFocused()
  for (const path of ['/api/users', '/api/cases/not-a-uuid', '/api/cases?limit=50', `${casePath.replace('/cases', '/api/cases')}/evidence?limit=101`, `${evidencePath.replace('/cases', '/api/cases')}/download?x=1`, `${evidencePath.replace('/cases', '/api/cases')}/custody?after=-2`, '/actuator/env', '/actuator/health/db']) {
    expect((await request.get(path)).status()).toBe(404)
  }
  // The dev boundary must reject this before it can reach the backend.
  expect((await request.post('/api/cases/', { data: {} })).status()).toBe(404)
  const membership = `${casePath.replace('/cases', '/api/cases')}/memberships`
  for (const method of ['GET', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE']) {
    expect((await request.fetch(membership, { method })).status()).toBe(404)
  }
  for (const path of [membership + '/', membership + '?extra=1', membership + '/extra', '/api/cases/invalid/memberships']) {
    expect((await request.post(path, { data: {} })).status()).toBe(404)
  }
  const deniedHost = await request.get('/', { headers: { Host: 'untrusted.invalid' } })
  expect(deniedHost.status()).toBe(403)
  const crossOrigin = await request.get('/', { headers: { Origin: 'https://untrusted.invalid' } })
  expect(crossOrigin.status()).toBe(403)
  expect(crossOrigin.headers()['access-control-allow-origin']).toBeUndefined()
})
