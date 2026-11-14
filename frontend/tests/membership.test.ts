import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { grantMembership, membershipErrors, membershipFailure } from '../src/cases/membership.ts'

const id = '00000000-0000-0000-0000-000000000001'
const fields = { userId: '00000000-0000-0000-0000-000000000002', responsibility: 'ANALYST' }
const item = { ...fields, caseId: id, active: true, assignedBy: id, assignedAt: '2026-11-13T09:00:00Z' }
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
async function fixture(handler: (init: RequestInit) => Response | Promise<Response> = () => json(item, 201)) {
  const calls: { path: string; init: RequestInit }[] = []
  let csrf = 0
  const client = new AuthenticationClient(async (input, init = {}) => {
    const path = String(input)
    calls.push({ path, init })
    if (path === '/api/auth/me') return json({ id, username: 'synthetic', roles: [{ authority: 'ROLE_INVESTIGATOR' }] })
    if (path === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: `synthetic-token-${++csrf}` })
    return handler(init)
  }, () => true)
  await client.login('synthetic', 'synthetic-password')
  return { client, calls }
}

test('membership sends exact fields once with fresh CSRF private Basic and session cookie', async () => {
  const { client, calls } = await fixture()
  assert.deepEqual(await grantMembership(id, fields, client), item)
  assert.deepEqual(calls.map(call => call.path), ['/api/auth/me', '/api/auth/csrf', '/api/auth/csrf', `/api/cases/${id}/memberships`])
  const init = calls[3].init
  assert.equal(init.method, 'POST')
  assert.equal(init.body, JSON.stringify(fields))
  assert.equal(init.credentials, 'same-origin')
  assert.equal(calls[2].init.credentials, 'same-origin')
  assert.equal(init.cache, 'no-store')
  assert.equal(init.redirect, 'error')
  assert.equal(init.mode, 'same-origin')
  assert.equal(init.referrerPolicy, 'no-referrer')
  assert.equal(new Headers(init.headers).get('X-CSRF-TOKEN'), 'synthetic-token-2')
  assert.equal(new Headers(init.headers).get('Content-Type'), 'application/json')
  assert.ok(new Headers(init.headers).get('Authorization')?.startsWith('Basic '))
})

test('membership validates exact UUID and responsibility before sending', async () => {
  const { client, calls } = await fixture()
  for (const invalid of [{ ...fields, userId: '' }, { ...fields, userId: 'synthetic-user' },
    { ...fields, userId: id + '\n' }, { ...fields, userId: '../auth/me' },
    { ...fields, responsibility: '' }, { ...fields, responsibility: 'ADMIN' }, { ...fields, responsibility: 'analyst' }]) {
    await assert.rejects(grantMembership(id, invalid, client), failure('badRequest'))
  }
  await assert.rejects(grantMembership('invalid', fields, client), failure('badRequest'))
  assert.equal(calls.length, 2)
  for (const responsibility of ['MANAGER', 'INVESTIGATOR', 'ANALYST', 'AUDITOR']) {
    assert.deepEqual(membershipErrors({ userId: id.toUpperCase(), responsibility }), {})
  }
})

test('membership maps 400 401 403 404 and 409 without exposing server bodies or retrying', async () => {
  for (const [status, code] of [[400, 'badRequest'], [401, 'credentials'], [403, 'forbidden'], [404, 'notFound'], [409, 'conflict']] as const) {
    const { client, calls } = await fixture(() => json({ detail: 'synthetic-private-detail' }, status))
    await assert.rejects(grantMembership(id, fields, client), error => failure(code)(error) && error instanceof Error && !error.message.includes('synthetic-private'))
    assert.equal(calls.filter(call => call.init.method === 'POST').length, 1)
    assert.equal(client.getSnapshot().status, status === 401 ? 'anonymous' : 'authenticated')
  }
})

test('membership treats server network unexpected status and malformed success as uncertain without retry', async () => {
  for (const handler of [() => json({}, 500), () => json({}, 503), () => { throw new Error('synthetic-private-network') },
    () => json(item, 200), () => json(item, 202), () => new Response(null, { status: 204 }),
    () => new Response('invalid', { status: 201 }), () => json({ ...item, caseId: 'fake' }, 201), () => json({}, 201),
    ...[{ userId: id }, { responsibility: 'MANAGER' }, { active: false }, { assignedBy: fields.userId }, { assignedAt: 'invalid' }].map(change => () => json({ ...item, ...change }, 201))]) {
    const { client, calls } = await fixture(handler)
    await assert.rejects(grantMembership(id, fields, client), error => failure('uncertain')(error) && membershipFailure(error).includes('may already have been granted'))
    assert.equal(calls.filter(call => call.init.method === 'POST').length, 1)
  }
})

test('membership CSRF refresh rejection never sends a POST', async () => {
  for (const status of [401, 403, 500]) {
    let csrf = 0
    let posts = 0
    const client = new AuthenticationClient(async (input, init = {}) => {
      if (init.method === 'POST') posts++
      if (input === '/api/auth/me') return json({ id, username: 'synthetic', roles: [{ authority: 'ROLE_INVESTIGATOR' }] })
      return ++csrf === 1 ? json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' }) : json({}, status)
    }, () => true)
    await client.login('synthetic', 'synthetic-password')
    await assert.rejects(grantMembership(id, fields, client), AuthenticationError)
    assert.equal(posts, 0)
  }
})

test('membership sign-out aborts pending POST and rejects late headers and bodies', async () => {
  for (const lateBody of [false, true]) {
    const response = deferred<Response>()
    const body = deferred<unknown>()
    const { client, calls } = await fixture(() => lateBody ? { status: 201, ok: true, json: () => body.promise } as Response : response.promise)
    const rejected = assert.rejects(grantMembership(id, fields, client), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve))
    client.signOut()
    assert.equal(calls[3].init.signal?.aborted, true)
    response.resolve(json(item, 201)); body.resolve(item)
    await rejected
    assert.equal(client.getSnapshot().status, 'anonymous')
  }
})

test('membership account switching rejects stale successes errors bodies and CSRF before POST', async () => {
  for (const status of [201, 400, 401, 403, 409, 500]) {
    const pending = deferred<Response>()
    const { client } = await fixture(() => pending.promise)
    const rejected = assert.rejects(grantMembership(id, fields, client), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve))
    await client.login('synthetic-second', 'synthetic-password')
    const context = client.getSnapshot()
    pending.resolve(json(item, status))
    await rejected
    assert.equal(client.getSnapshot(), context)
  }
  const pending = deferred<unknown>()
  const { client } = await fixture(() => ({ status: 201, ok: true, json: () => pending.promise }) as Response)
  const rejected = assert.rejects(grantMembership(id, fields, client), failure('cancelled'))
  await new Promise(resolve => setImmediate(resolve))
  await client.login('synthetic-second', 'synthetic-password')
  pending.resolve(item)
  await rejected
  // Already-resolved CSRF still yields a microtask: sign-out must stop the POST.
  const next = await fixture()
  const stopped = assert.rejects(grantMembership(id, fields, next.client), failure('cancelled'))
  next.client.signOut()
  await stopped
  assert.equal(next.calls.filter(call => call.init.method === 'POST').length, 0)
})
