import { test, expect, type Page } from '@playwright/test'
import AxeBuilder from '@axe-core/playwright'
import { mockAuthentication, navigateWithinApp, signIn } from './auth-fixture'
import { evidenceId, ownerId, recipientId, otherId, id, eventAt, custodyPath, custodyPage } from '../custody-fixtures'
import type { CustodyEvent, Transfer } from '../../src/evidence/custody'

async function setup(page: Page, version = 0, actor = ownerId, role = 'INVESTIGATOR', changing = false) {
  await mockAuthentication(page)
  const state = { version, custodian: ownerId, actor, role, due: true,
    events: Array.from({ length: version + 1 }, (_, i) => eventAt(i)), transfer: null as Transfer | null,
    posts: [] as { path: string; body: Record<string, string | number>; token: string }[], reads: [] as string[] }
  if (version % 2) state.transfer = { id: state.events.at(-1)!.transfer_id!, evidence_id: evidenceId, requester_id: ownerId,
    recipient_id: recipientId, expected_version: version - 1, reason: 'Request reason', expires_at: '2026-11-17T12:00:00+00:00', state: 'PENDING' }
  await page.route('**/api/auth/me', route => route.fulfill({ json: { id: state.actor, username: 'synthetic', roles: [{ authority: 'ROLE_' + state.role }] } }))
  let tokens = 0
  await page.route('**/api/auth/csrf', route => route.fulfill({ json: { headerName: 'X-CSRF-TOKEN', token: 'synthetic-' + ++tokens } }))
  await page.route(new RegExp(custodyPath + '(?:\\?.*)?$'), async route => {
    state.reads.push(route.request().url())
    if (state.role === 'ADMIN') return route.fulfill({ status: 404 })
    const after = Number(new URL(route.request().url()).searchParams.get('after') ?? -1)
    if (changing && after === version - 1) { changing = false; state.version++; state.events.push(eventAt(state.version)) }
    await route.fulfill({ json: { custodianId: state.custodian, version: state.version, events: state.events.filter(event => event.sequence > after).slice(0, 100) }, headers: { 'Cache-Control': 'no-store' } })
  })
  await page.route(custodyPath + '/requests**', async route => {
    const request = route.request(), body = request.postDataJSON() as Record<string, string | number>
    const path = new URL(request.url()).pathname, operation = path.split('/').at(-1)!
    state.posts.push({ path, body, token: (await request.allHeaders())['x-csrf-token'] })
    if (state.role === 'AUDITOR' || state.role === 'ADMIN') return route.fulfill({ status: 404 })
    const reply = () => route.fulfill({ json: state.transfer, headers: { 'Cache-Control': 'no-store' } })
    if (operation === 'requests' && state.transfer?.id === body.requestId) return reply()
    if (body.expectedVersion !== state.version || operation === 'expire' && !state.due) return route.fulfill({ status: 409 })
    const previous = state.custodian
    if (operation === 'requests') state.transfer = { id: String(body.requestId), evidence_id: evidenceId, requester_id: state.actor,
      recipient_id: String(body.recipientId), expected_version: state.version, reason: String(body.reason), expires_at: '2026-11-17T12:00:00+00:00', state: 'PENDING' }
    else {
      if (!state.transfer) return route.fulfill({ status: 404 })
      const terminal = { accept: 'ACCEPTED', reject: 'REJECTED', cancel: 'CANCELLED', expire: 'EXPIRED' } as const
      state.transfer = { ...state.transfer, state: terminal[operation as keyof typeof terminal] }
      if (operation === 'accept') state.custodian = state.transfer.recipient_id
    }
    state.version++
    const event: CustodyEvent = { ...eventAt(state.version), id: id(900000 + state.version), actor_id: state.actor,
      action: operation === 'requests' ? 'TRANSFER_REQUESTED' : `TRANSFER_${state.transfer!.state}` as CustodyEvent['action'],
      previous_custodian: previous, proposed_custodian: state.transfer!.recipient_id, custodian_id: state.custodian,
      transfer_id: state.transfer!.id, reason: String(body.reason) }
    state.events.push(event)
    await reply()
  })
  await page.goto('/login'); await signIn(page); await navigateWithinApp(page, custodyPage)
  await expect(page.getByTestId('custody-version')).toBeVisible()
  return state
}
const status = (page: Page) => page.getByRole('region', { name: 'Custody command status', exact: true })
const actions = (page: Page) => page.getByRole('region', { name: 'Custody actions', exact: true })
async function submit(page: Page, operation: string, reason = 'Explicit resolution reason') {
  await page.getByLabel('Action', { exact: true }).selectOption(operation)
  await page.getByLabel('Reason (required)', { exact: true }).fill(reason)
  await actions(page).getByRole('button', { name: new RegExp('^(Request|Accept|Reject|Cancel|Expire) transfer$') }).click()
}

test('custody keyboard request and cancellation preserve authoritative history and accessibility', async ({ page }) => {
  const state = await setup(page)
  await page.getByLabel('Recipient UUID (required)').fill(recipientId)
  await page.getByLabel('Reason (required)').fill('<synthetic> request reason')
  await page.getByRole('button', { name: 'Request transfer', exact: true }).focus(); await page.keyboard.press('Enter')
  await expect(page.getByTestId('custody-version')).toHaveText('1'); await expect(page.getByTestId('custodian')).toHaveText(ownerId)
  await expect(status(page)).toContainText('Recorded transfer outcome: PENDING')
  await expect(page.getByText('Backend receipt deadline:', { exact: false })).toBeVisible()
  await submit(page, 'cancel')
  await expect(page.getByTestId('custody-version')).toHaveText('2'); await expect(page.getByTestId('custodian')).toHaveText(ownerId)
  await expect(status(page)).toContainText('CANCELLED'); expect(state.posts).toHaveLength(2)
  expect(state.posts[0].token).not.toBe(state.posts[1].token)
  expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
  await expect(page.locator('main img, main iframe, main object')).toHaveCount(0)
})

test('custody recipient acceptance rejection and explicit expiration use original request facts', async ({ page }) => {
  for (const operation of ['accept', 'reject', 'expire']) {
    const state = await setup(page, 1, operation === 'expire' ? otherId : recipientId, 'ANALYST')
    await expect(page.getByText('Exact deadline unavailable from history.', { exact: false })).toBeVisible()
    if (operation === 'expire') {
      state.due = false; await submit(page, operation)
      await expect(status(page).getByRole('alert')).toContainText('Custody conflict'); expect(state.version).toBe(1)
      state.due = true; await page.getByRole('button', { name: 'Refresh custody', exact: true }).click()
    }
    await submit(page, operation)
    await expect(page.getByTestId('custody-version')).toHaveText('2')
    await expect(page.getByTestId('custodian')).toHaveText(operation === 'accept' ? recipientId : ownerId)
    expect(state.transfer!.expected_version).toBe(0); expect(state.transfer!.reason).toBe('Request reason')
    expect(state.posts.at(-1)!.body.reason).toBe('Explicit resolution reason')
    expect((await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21aa']).analyze()).violations).toEqual([])
  }
})

test('custody bounded history pagination and latest tail never fetch every page', async ({ page }) => {
  const state = await setup(page, 120)
  await expect(page.getByRole('list', { name: 'Custody events', exact: true }).getByRole('listitem')).toHaveCount(100)
  expect(state.reads.every(url => !new URL(url).search || new URL(url).search === '?after=119')).toBe(true)
  await expect(page.getByRole('button', { name: 'Request transfer', exact: true })).toBeEnabled()
  await page.getByRole('button', { name: 'Load more custody events', exact: true }).click()
  await expect(page.getByRole('list', { name: 'Custody events', exact: true }).getByRole('listitem')).toHaveCount(121)
  await expect(page.getByRole('button', { name: 'Load more custody events', exact: true })).toBeDisabled()
  expect(state.reads.filter(url => new URL(url).search === '?after=99')).toHaveLength(1)
  expect(state.posts).toHaveLength(0)
})

test('custody changing versions and invalid history disable mutations without polling', async ({ page }) => {
  const state = await setup(page, 120, ownerId, 'INVESTIGATOR', true)
  await expect(page.getByRole('alert')).toContainText('Custody changed during reads')
  await expect(page.getByRole('button', { name: 'Request transfer', exact: true })).toHaveCount(0)
  const count = state.reads.length
  await page.clock.install(); await page.clock.fastForward(60_000)
  expect(state.reads).toHaveLength(count); expect(state.posts).toHaveLength(0)
  await page.getByRole('button', { name: 'Refresh custody', exact: true }).click()
  await expect(page.getByLabel('Action', { exact: true })).toHaveValue('cancel')
  await page.route(new RegExp(custodyPath + '(?:\\?.*)?$'), route => route.fulfill({ json: { custodianId: ownerId, version: 0, events: [] }, headers: { 'Cache-Control': 'no-store' } }))
  await page.getByRole('button', { name: 'Refresh custody', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('could not be loaded or validated')
  await expect(page.getByLabel('Action', { exact: true })).toHaveCount(0)
})

test('custody ambiguous acknowledgements retry exact commands even after refresh failure', async ({ page }) => {
  const state = await setup(page)
  await page.evaluate(() => {
    const original = window.fetch.bind(window)
    window.fetch = async (input, init) => {
      const result = await original(input, init)
      if (init?.method === 'POST' && String(input).endsWith('/custody/requests')) {
        window.fetch = original; throw new Error('Synthetic discarded response')
      }
      return result
    }
  })
  await page.getByLabel('Recipient UUID (required)').fill(recipientId); await submit(page, 'request', 'Exact request reason ')
  await expect(status(page).getByRole('alert')).toContainText('Outcome uncertain')
  await expect(page.getByTestId('custody-version')).toHaveText('0'); expect(state.version).toBe(1)
  await page.route(new RegExp(custodyPath + '(?:\\?.*)?$'), route => route.fulfill({ status: 503 }), { times: 1 })
  await page.getByRole('button', { name: 'Refresh custody', exact: true }).click()
  await expect(page.getByRole('heading', { name: 'Custody unavailable', exact: true })).toBeVisible()
  await expect(status(page).getByRole('alert')).toContainText('Outcome uncertain')
  await page.getByRole('button', { name: 'Retry exact attempt', exact: true }).click()
  await expect(page.getByTestId('custody-version')).toHaveText('1'); await expect(status(page)).toContainText('PENDING')
  expect(state.posts).toHaveLength(2); expect(state.posts[0].body).toEqual(state.posts[1].body)
  expect(state.posts[0].token).not.toBe(state.posts[1].token)
  await navigateWithinApp(page, '/'); await navigateWithinApp(page, custodyPage)
  await expect(page.getByText('Exact deadline unavailable from history.', { exact: false })).toBeVisible()
  await expect(page.getByText('Backend receipt deadline:', { exact: false })).toHaveCount(0)
})

test('custody roles validation denials malformed success and CSRF fail without transitions', async ({ page }) => {
  const state = await setup(page)
  await actions(page).getByRole('button', { name: 'Request transfer', exact: true }).click()
  await expect(page.getByLabel('Recipient UUID (required)')).toBeFocused(); expect(state.posts).toHaveLength(0)
  await page.getByLabel('Recipient UUID (required)').fill(recipientId)
  await page.route('**/api/auth/csrf', route => route.fulfill({ status: 403 }))
  await submit(page, 'request'); await expect(status(page).getByRole('alert')).toContainText('denied'); expect(state.posts).toHaveLength(0)
  for (const role of ['AUDITOR', 'ANALYST']) {
    await page.unroute('**/api/auth/csrf')
    await setup(page, 1, recipientId, role)
    if (role === 'AUDITOR') await expect(page.getByLabel('Action', { exact: true })).toHaveCount(0)
    else {
      await page.route(custodyPath + '/requests/**', route => route.fulfill({ status: 404 }), { times: 1 })
      await submit(page, 'accept'); await expect(status(page).getByRole('alert')).toContainText('denied')
      await expect(page.getByTestId('custodian')).toHaveText(ownerId)
    }
  }
  await setup(page)
  await page.route(custodyPath + '/requests', route => route.fulfill({ json: { state: 'ACCEPTED' }, headers: { 'Cache-Control': 'no-store' } }))
  await page.getByLabel('Recipient UUID (required)').fill(recipientId); await submit(page, 'request')
  await expect(status(page).getByRole('alert')).toContainText('Outcome uncertain')
  await expect(page.getByTestId('custodian')).toHaveText(ownerId)
})

async function installGate(page: Page, phase: 'headers' | 'body', responseStatus: number) {
  await page.evaluate(({ path, phase, responseStatus, owner, evidence }) => {
    const original = window.fetch, state = { started: false, reading: false, cancelled: false, released: false, posts: 0, release: () => {} }
    Object.assign(window, { custodyGate: state })
    window.fetch = async (...args) => {
      if (String(args[0]) !== path) return original(...args)
      state.started = true; state.posts++
      const input = JSON.parse(String(args[1]?.body))
      const body = JSON.stringify({ id: input.requestId, evidence_id: evidence, requester_id: owner, recipient_id: input.recipientId,
        expected_version: input.expectedVersion, reason: input.reason, expires_at: '2026-11-17T12:00:00+00:00', state: 'PENDING' })
      const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
      if (phase === 'headers') {
        await new Promise<void>(done => { state.release = done }); state.released = true
        return new Response(body, { status: responseStatus, headers })
      }
      return new Response(new ReadableStream<Uint8Array>({ pull(controller) {
        state.reading = true; controller.enqueue(new TextEncoder().encode(body.slice(0, 10)))
        return new Promise<void>(done => { state.release = () => { try { controller.enqueue(new TextEncoder().encode(body.slice(10))); controller.close() } catch { /* cancelled owned source */ } state.released = true; done() } })
      }, cancel() { state.cancelled = true } }, { highWaterMark: 0 }), { headers })
    }
  }, { path: custodyPath + '/requests', phase, responseStatus, owner: ownerId, evidence: evidenceId })
}
const gate = (page: Page) => page.evaluate(() => {
  const value = (window as unknown as { custodyGate: { started: boolean; reading: boolean; cancelled: boolean; posts: number } }).custodyGate
  return { started: value.started, reading: value.reading, cancelled: value.cancelled, posts: value.posts }
})
const release = (page: Page) => page.evaluate(() => (window as unknown as { custodyGate: { release: () => void } }).custodyGate.release())

test('custody account navigation late 401 duplicate clicks and body timeout remain isolated', async ({ page }) => {
  for (const [phase, action, code] of [['headers', 'switch', 401], ['headers', 'route', 200], ['body', 'switch', 200], ['body', 'timeout', 200]] as const) {
    const state = await setup(page)
    if (action === 'timeout') await page.clock.install()
    await installGate(page, phase, code)
    await page.getByLabel('Recipient UUID (required)').fill(recipientId); await submit(page, 'request')
    await expect.poll(async () => phase === 'body' ? (await gate(page)).reading : (await gate(page)).started).toBe(true)
    const button = actions(page).getByRole('button')
    await expect(button).toBeDisabled(); await button.dispatchEvent('click'); expect((await gate(page)).posts).toBe(1)
    if (action === 'route') await navigateWithinApp(page, '/cases')
    if (action === 'switch') {
      await page.getByRole('button', { name: 'Local sign-out', exact: true }).click(); state.actor = otherId
      await signIn(page, 'second')
    }
    if (action === 'timeout') {
      await page.clock.fastForward(20001)
      await expect(status(page).getByRole('alert')).toContainText('Outcome uncertain')
      await expect(page.getByTestId('custody-version')).toHaveText('0')
    }
    const destination = page.url(); await release(page)
    expect(page.url()).toBe(destination)
    if (action !== 'timeout') await expect(status(page)).toHaveCount(0)
    if (action === 'switch') expect(await page.evaluate(async () => (await import(String('/src/auth/client.ts'))).authentication.getSnapshot().identity?.id)).toBe(otherId)
    if (phase === 'body') expect((await gate(page)).cancelled).toBe(true)
    expect((await gate(page)).posts).toBe(1)
    expect(await page.evaluate(() => ({ local: localStorage.length, session: sessionStorage.length }))).toEqual({ local: 0, session: 0 })
  }
})

test('custody real HTTPS proxy rejects unsupported methods queries encodings and authority', async ({ page, request }) => {
  await setup(page)
  for (const suffix of ['/', '?after=', '?after=-2', '?after=01', '?after=0&after=1', '?after=9007199254740992', '?after=%31', '/requests/' + ownerId, '/requests/' + ownerId + '/take']) {
    for (const method of ['GET', 'POST']) expect((await request.fetch(custodyPath + suffix, { method })).status(), method + ' ' + suffix).toBe(404)
  }
  for (const method of ['PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) expect((await request.fetch(custodyPath, { method })).status()).toBe(404)
  for (const action of ['accept', 'reject', 'cancel', 'expire']) {
    const path = custodyPath + `/requests/${ownerId}/${action}`
    expect((await request.get(path)).status()).toBe(404)
    expect((await request.post(path + '?x=1')).status()).toBe(404)
    expect((await request.post(path + '/')).status()).toBe(404)
  }
  expect((await request.get(custodyPath.replace('/custody', '/%63ustody'))).status()).toBe(404)
  expect((await request.get(custodyPath, { headers: { Origin: 'https://untrusted.invalid' } })).status()).toBe(403)
  expect((await request.get(custodyPath, { headers: { Host: 'localhost:5173' } })).status()).toBe(403)
})
