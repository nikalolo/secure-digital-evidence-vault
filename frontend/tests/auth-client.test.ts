import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'

const identity = (username = 'synthetic-user') => ({ id: 'synthetic-id', username, roles: [{ authority: 'ROLE_INVESTIGATOR' }] })
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })
const token = (value = 'synthetic-token') => json({ headerName: 'X-CSRF-TOKEN', token: value })
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
function fixture(handler?: (path: string, init: RequestInit, index: number) => Promise<Response> | Response) {
  const calls: { path: string; init: RequestInit }[] = []
  const send: typeof fetch = async (input, init = {}) => {
    const path = String(input)
    calls.push({ path, init })
    return handler ? handler(path, init, calls.length) : path === '/api/auth/me' ? json(identity()) : token()
  }
  return { calls, client: new AuthenticationClient(send, () => true) }
}

test('authentication commits only after real-contract identity and CSRF bootstrap', async () => {
  const { client, calls } = fixture()
  await client.login('synthetic-user', 'synthetic-password')
  assert.equal(client.getSnapshot().identity?.username, 'synthetic-user')
  assert.deepEqual(client.getSnapshot().identity?.roles, ['INVESTIGATOR'])
  assert.deepEqual(calls.map(call => call.path), ['/api/auth/me', '/api/auth/csrf'])
  for (const { path, init } of calls) {
    assert.ok(new Headers(init.headers).get('Authorization') === `Basic ${btoa('synthetic-user:synthetic-password')}`)
    assert.equal(init.credentials, path === '/api/auth/me' ? 'omit' : 'same-origin')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.redirect, 'error')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.referrerPolicy, 'no-referrer')
  }
  assert.ok(!JSON.stringify(client.getSnapshot()).includes('synthetic-password'))
  assert.ok(!JSON.stringify(client).includes('Basic '))
})

test('incorrect credentials and 401 clear identity and credentials', async () => {
  const { client, calls } = fixture(() => json({ private: 'ignored body' }, 401))
  await assert.rejects(client.login('synthetic-user', 'synthetic-wrong'), failure('credentials'))
  assert.equal(client.getSnapshot().status, 'anonymous')
  await assert.rejects(client.request('/api/auth/me'), failure('forbidden'))
  assert.equal(calls.length, 1)
})

test('generic 5xx and network failures expose fixed safe messages', async () => {
  for (const handler of [() => json({ private: 'sensitive-server-detail' }, 503), () => { throw new Error('sensitive-network-detail') }]) {
    const { client } = fixture(handler)
    await assert.rejects(client.login('synthetic-user', 'synthetic-password'), error =>
      failure('unavailable')(error) && error instanceof Error && !error.message.includes('sensitive-'))
    assert.equal(client.getSnapshot().identity, null)
  }
})

test('incomplete CSRF bootstrap and unsupported identity fail closed', async () => {
  for (const response of [json({ headerName: 'Authorization', token: 'synthetic-token' }), token(''), json({}, 403), json({}, 500)]) {
    const { client } = fixture(path => path === '/api/auth/me' ? json(identity()) : response)
    await assert.rejects(client.login('synthetic-user', 'synthetic-password'))
    assert.equal(client.getSnapshot().status, 'anonymous')
  }
  const { client } = fixture(() => json({ ...identity(), roles: [{ authority: 'ROLE_UNKNOWN' }] }))
  await assert.rejects(client.login('synthetic-user', 'synthetic-password'), failure('unavailable'))
  assert.equal(client.getSnapshot().status, 'anonymous')
})

test('local sign-out aborts pending requests and prevents further authenticated calls', async () => {
  const pending = deferred<Response>()
  const { client, calls } = fixture((path, _init, index) => index > 2 ? pending.promise : path === '/api/auth/me' ? json(identity()) : token())
  await client.login('synthetic-user', 'synthetic-password')
  const request = client.request('/api/auth/me')
  const rejected = assert.rejects(request, failure('cancelled'))
  client.signOut()
  assert.ok(calls[2].init.signal?.aborted)
  assert.equal(client.getSnapshot().identity, null)
  pending.resolve(json(identity()))
  await rejected
  await assert.rejects(client.request('/api/auth/me'), failure('forbidden'))
  assert.equal(calls.length, 3)
})

test('late login and old-account 401 cannot restore or clear a new identity', async () => {
  for (const status of [200, 401]) {
    const pending = deferred<Response>()
    const { client, calls } = fixture((path, _init, index) => index === 1 ? pending.promise : path === '/api/auth/me' ? json(identity('synthetic-second')) : token())
    const previous = client.login('synthetic-first', 'synthetic-password')
    const rejected = assert.rejects(previous, failure('cancelled'))
    await client.login('synthetic-second', 'synthetic-password')
    assert.ok(calls[0].init.signal?.aborted)
    pending.resolve(json(identity('synthetic-first'), status))
    await rejected
    assert.equal(client.getSnapshot().identity?.username, 'synthetic-second')
  }
})

test('late response bodies and CSRF bootstrap cannot revive a signed-out context', async () => {
  const body = deferred<unknown>()
  const { client } = fixture(path => path === '/api/auth/me' ? json(identity()) : ({ ok: true, status: 200, json: () => body.promise }) as Response)
  const login = client.login('synthetic-user', 'synthetic-password')
  const rejected = assert.rejects(login, failure('cancelled'))
  await new Promise(resolve => setImmediate(resolve))
  client.signOut()
  body.resolve({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' })
  await rejected
  assert.equal(client.getSnapshot().identity, null)
})

test('each unsafe request refreshes CSRF with the session cookie and overwrites caller tokens', async () => {
  let refresh = 0
  const { client, calls } = fixture(path => path === '/api/auth/me' ? json(identity()) : path === '/api/auth/csrf' ? token(`synthetic-token-${++refresh}`) : json({ ok: true }))
  await client.login('synthetic-user', 'synthetic-password')
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE'] as const) {
    await client.request('/api/future-command', { method, headers: { 'X-CSRF-TOKEN': 'synthetic-stale', Authorization: 'ignored' }, body: '{}' })
    const last = calls.at(-1)!
    assert.equal(last.init.method, method)
    assert.equal(last.init.credentials, 'same-origin')
    assert.ok(new Headers(last.init.headers).get('X-CSRF-TOKEN') === `synthetic-token-${refresh}`)
    assert.ok(new Headers(last.init.headers).get('Authorization')?.startsWith('Basic '))
  }
  assert.equal(refresh, 5)
})

test('unsafe failures including ambiguous network loss and 403 are never retried', async () => {
  for (const status of [0, 401, 403, 500]) {
    const { client, calls } = fixture(path => {
      if (path === '/api/auth/me') return json(identity())
      if (path === '/api/auth/csrf') return token()
      if (!status) throw new TypeError('synthetic-connection-loss')
      return json({}, status)
    })
    await client.login('synthetic-user', 'synthetic-password')
    await assert.rejects(client.request('/api/future-command', { method: 'POST', body: '{}' }))
    assert.equal(calls.filter(call => call.init.method === 'POST').length, 1)
    assert.equal(calls.filter(call => call.path === '/api/auth/csrf').length, 2)
    if (status === 401) assert.equal(client.getSnapshot().status, 'anonymous')
  }
})

test('CSRF refresh failure never sends an unsafe request', async () => {
  const { client, calls } = fixture((path, _init, index) => path === '/api/auth/me' ? json(identity()) : index <= 2 ? token() : json({}, 403))
  await client.login('synthetic-user', 'synthetic-password')
  await assert.rejects(client.request('/api/future-command', { method: 'POST' }), failure('forbidden'))
  assert.equal(calls.length, 3)
  assert.equal(calls.filter(call => call.init.method === 'POST').length, 0)
})

test('new clients require credentials and external or malformed request targets are refused', async () => {
  const { client, calls } = fixture()
  await assert.rejects(client.request('/api/auth/me'), failure('forbidden'))
  assert.equal(calls.length, 0)
  await client.login('synthetic-user', 'synthetic-password')
  for (const path of ['https://untrusted.invalid/api/auth/me', '//untrusted.invalid/api/auth/me', '/api/../auth/me', '/api/%2e%2e/me', '/api/auth/me#fragment', '/api\\auth/me']) {
    await assert.rejects(client.request(path), failure('forbidden'))
  }
  assert.equal(calls.length, 2)
})

test('HTTP transport and Basic delimiter/control injection are refused before sending', async () => {
  let count = 0
  const client = new AuthenticationClient(async () => { count++; return json(identity()) }, () => false)
  await assert.rejects(client.login('synthetic-user', 'synthetic-password'), failure('transport'))
  assert.equal(count, 0)
  const fixtureValue = fixture()
  for (const [username, password] of [['user:other', 'synthetic'], ['user\n', 'synthetic'], ['user', 'synthetic\r']]) {
    await assert.rejects(fixtureValue.client.login(username, password), failure('credentials'))
  }
  assert.equal(fixtureValue.calls.length, 0)
})
