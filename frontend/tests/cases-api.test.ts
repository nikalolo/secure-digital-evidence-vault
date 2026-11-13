import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { getCase, listCases } from '../src/cases/api.ts'

const id = '00000000-0000-0000-0000-000000000001'
const item = { id, title: 'Synthetic investigation', description: 'Synthetic description',
  responsibleInvestigator: id, createdBy: id, createdAt: '2026-11-13T09:00:00Z' }
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
async function fixture(handler: (path: string) => Promise<Response> | Response) {
  const calls: { path: string; init: RequestInit }[] = []
  const client = new AuthenticationClient(async (input, init = {}) => {
    const path = String(input)
    calls.push({ path, init })
    if (path === '/api/auth/me') {
      const username = atob(new Headers(init.headers).get('Authorization')!.slice(6)).split(':')[0]
      return json({ id: username === 'synthetic-second' ? '00000000-0000-0000-0000-000000000002' : id,
        username, roles: [{ authority: 'ROLE_INVESTIGATOR' }] })
    }
    if (path === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' })
    return handler(path)
  }, () => true)
  await client.login('synthetic-user', 'synthetic-password')
  return { client, calls }
}

test('case reads use exact GET contracts with private authentication and no caching', async () => {
  const { client, calls } = await fixture(path => json(path === '/api/cases' ? [item] : item))
  assert.deepEqual(await listCases(client), [item])
  assert.deepEqual(await getCase(id, client), item)
  assert.deepEqual(calls.slice(2).map(call => call.path), ['/api/cases', `/api/cases/${id}`])
  for (const { init } of calls.slice(2)) {
    assert.equal(init.method, 'GET')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.mode, 'same-origin')
    assert.equal(init.credentials, 'omit')
    assert.equal(init.redirect, 'error')
    assert.equal(init.referrerPolicy, 'no-referrer')
    assert.ok(new Headers(init.headers).get('Authorization')?.startsWith('Basic '))
    assert.equal(new Headers(init.headers).get('X-CSRF-TOKEN'), null)
  }
})

test('empty and capped case arrays preserve server ordering without invented pagination', async () => {
  for (const size of [0, 2, 100]) {
    const cases = Array.from({ length: size }, (_, index) => ({ ...item, id: `00000000-0000-0000-0000-${String(100 - index).padStart(12, '0')}` }))
    const { client, calls } = await fixture(() => json(cases))
    assert.deepEqual(await listCases(client), cases)
    assert.equal(calls.length, 3)
    assert.equal(calls[2].path, '/api/cases')
  }
})

test('case 401 clears authentication while 403 and 404 preserve safe denial distinctions', async () => {
  for (const [status, code] of [[401, 'credentials'], [403, 'forbidden'], [404, 'notFound']] as const) {
    for (const read of [listCases, (client: AuthenticationClient) => getCase(id, client)]) {
      const { client } = await fixture(() => json({ detail: 'synthetic-private-detail' }, status))
      await assert.rejects(read(client), failure(code))
      assert.equal(client.getSnapshot().status, status === 401 ? 'anonymous' : 'authenticated')
    }
  }
})

test('case network server and malformed responses fail safely without retry', async () => {
  for (const handler of [() => json({ detail: 'synthetic-private-detail' }, 500),
    () => { throw new Error('synthetic-private-network') }, () => new Response('invalid-json')]) {
    for (const read of [listCases, (client: AuthenticationClient) => getCase(id, client)]) {
      const { client, calls } = await fixture(handler)
      await assert.rejects(read(client), error => failure('unavailable')(error) && error instanceof Error && !error.message.includes('synthetic-private'))
      assert.equal(calls.length, 3)
    }
  }
})

test('case payload validation rejects incomplete mismatched duplicate and over-limit data', async () => {
  for (const data of [{ content: [item] }, [null], [{ ...item, createdAt: 'invalid' }], [{ ...item, createdBy: 'invalid' }],
    [{ ...item, title: 123 }], [item, item], Array.from({ length: 101 }, () => item)]) {
    const { client } = await fixture(() => json(data))
    await assert.rejects(listCases(client), failure('unavailable'))
  }
  const { client, calls } = await fixture(() => json({ ...item, id: '00000000-0000-0000-0000-000000000002' }))
  await assert.rejects(getCase(id, client), failure('unavailable'))
  for (const invalid of ['new', '../auth/me', `${id}?x=1`, `${id}/evidence`, `${id}\n`]) await assert.rejects(getCase(invalid, client), failure('notFound'))
  assert.equal(calls.length, 3)
  const valid = await fixture(() => json({ ...item, internal: 'synthetic-private-detail' }))
  assert.deepEqual(await getCase(id, valid.client), item)
})

test('sign-out aborts pending case list and detail responses including late bodies', async () => {
  for (const read of [listCases, (client: AuthenticationClient) => getCase(id, client)]) {
    for (const lateBody of [false, true]) {
      const pending = deferred<Response>()
      const body = deferred<unknown>()
      const { client, calls } = await fixture(() => lateBody ? ({ ok: true, status: 200, json: () => body.promise } as Response) : pending.promise)
      const rejected = assert.rejects(read(client), failure('cancelled'))
      await new Promise(resolve => setImmediate(resolve))
      client.signOut()
      assert.ok(calls[2].init.signal?.aborted)
      pending.resolve(json(item)); body.resolve(item)
      await rejected
      assert.equal(client.getSnapshot().identity, null)
    }
  }
})

test('account switching rejects old case successes failures and bodies without clearing the new account', async () => {
  for (const read of [listCases, (client: AuthenticationClient) => getCase(id, client)]) {
    for (const status of [200, 401, 403, 404, 500]) {
      const pending = deferred<Response>()
      const { client } = await fixture(() => pending.promise)
      const rejected = assert.rejects(read(client), failure('cancelled'))
      await client.login('synthetic-second', 'synthetic-password')
      const context = client.getSnapshot()
      pending.resolve(json(item, status))
      await rejected
      assert.equal(client.getSnapshot(), context)
      assert.equal(context.status, 'authenticated')
      assert.equal(context.identity?.username, 'synthetic-second')
    }
    const body = deferred<unknown>()
    const { client } = await fixture(() => ({ ok: true, status: 200, json: () => body.promise } as Response))
    const rejected = assert.rejects(read(client), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve))
    await client.login('synthetic-second', 'synthetic-password')
    body.resolve(item)
    await rejected
    assert.equal(client.getSnapshot().status, 'authenticated')
  }
})
