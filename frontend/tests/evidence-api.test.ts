import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { evidenceFailure, getEvidence, listEvidence } from '../src/evidence/api.ts'

const caseId = 'abcdef01-abcd-abcd-abcd-abcdef012345'
const id = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const other = 'abcdef03-abcd-abcd-abcd-abcdef012345'
const item = { id, originalFilename: '<script>synthetic</script>.txt', receivedAt: '2026-11-14T09:00:00.123456Z', submittedBy: other, byteCount: 42, sha256: 'ab'.repeat(32), status: 'READY' }
const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status })
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>(done => { resolve = done })
  return { promise, resolve }
}
async function fixture(handler: (path: string) => Response | Promise<Response>) {
  const calls: { path: string; init: RequestInit }[] = []
  const client = new AuthenticationClient(async (input, init = {}) => {
    const path = String(input); calls.push({ path, init })
    if (path === '/api/auth/me') {
      const username = atob(new Headers(init.headers).get('Authorization')!.slice(6)).split(':')[0]
      return json({ id: username === 'second' ? other : id, username, roles: [{ authority: 'ROLE_AUDITOR' }] })
    }
    if (path === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-token' })
    return handler(path)
  }, () => true)
  await client.login('first', 'synthetic-password')
  return { client, calls }
}

test('evidence reads use exact public GET contracts private Basic and no session cookies or bytes', async () => {
  const { client, calls } = await fixture(path => json(path.includes('?') ? { items: [item], nextCursor: null } : item))
  const page = await listEvidence(caseId, null, client)
  assert.deepEqual(page, { items: [item], nextCursor: null })
  assert.deepEqual(await getEvidence(caseId, id, client), item)
  assert.deepEqual(calls.slice(2).map(call => call.path), [`/api/cases/${caseId}/evidence?limit=50`, `/api/cases/${caseId}/evidence/${id}`])
  assert.ok(Object.isFrozen(page) && Object.isFrozen(page.items) && Object.isFrozen(page.items[0]))
  for (const { init } of calls.slice(2)) {
    assert.equal(init.method, 'GET'); assert.equal(init.credentials, 'omit'); assert.equal(init.cache, 'no-store')
    assert.equal(init.mode, 'same-origin'); assert.equal(init.redirect, 'error'); assert.equal(init.referrerPolicy, 'no-referrer')
    assert.ok(new Headers(init.headers).get('Authorization')?.startsWith('Basic '))
    assert.equal(new Headers(init.headers).get('X-CSRF-TOKEN'), null)
    assert.equal(init.body, undefined)
  }
})

test('evidence pagination reuses opaque case-bound cursors and preserves empty and terminal pages', async () => {
  const { client, calls } = await fixture(path => json(path.includes('cursor=') ? { items: [], nextCursor: null } : { items: [item], nextCursor: 'opaque_A-9' }))
  const first = await listEvidence(caseId, null, client)
  assert.deepEqual(first.nextCursor, { caseId, value: 'opaque_A-9' })
  assert.deepEqual(await listEvidence(caseId, first.nextCursor, client), { items: [], nextCursor: null })
  assert.equal(calls[3].path, `/api/cases/${caseId}/evidence?limit=50&cursor=opaque_A-9`)
  assert.deepEqual(Object.keys(first).sort(), ['items', 'nextCursor'])
  await assert.rejects(listEvidence(other, first.nextCursor, client), failure('badRequest'))
  assert.equal(calls.length, 4)
})

test('evidence invalid identifiers and cursor injection are refused before requests', async () => {
  const { client, calls } = await fixture(() => json(item))
  for (const invalid of ['', '../auth/me', id + '\n', id + '/download', 'short']) {
    await assert.rejects(listEvidence(invalid, null, client), failure('notFound'))
    await assert.rejects(getEvidence(caseId, invalid, client), failure('notFound'))
    await assert.rejects(getEvidence(invalid, id, client), failure('notFound'))
  }
  for (const value of ['', 'x'.repeat(201), 'token\n', 'token=', 'a&limit=100', '%2f', '漢']) {
    await assert.rejects(listEvidence(caseId, { caseId, value }, client), failure('badRequest'))
  }
  assert.equal(calls.length, 2)
  assert.deepEqual(await getEvidence(caseId.toUpperCase(), id.toUpperCase(), client), item)
})

test('evidence rejects malformed fields unsafe integers private properties and invalid page contracts', async () => {
  const changes = [{ id: 'invalid' }, { submittedBy: null }, { originalFilename: '' }, { originalFilename: ' '.repeat(2) },
    { originalFilename: 'x'.repeat(201) }, { originalFilename: 'x\0y' }, { receivedAt: 'invalid' }, { receivedAt: '2026-02-30T00:00:00Z' },
    { receivedAt: item.receivedAt + '\n' }, { byteCount: -1 }, { byteCount: 0 }, { byteCount: 1.5 }, { byteCount: Number.MAX_SAFE_INTEGER + 1 },
    { byteCount: '42' }, { sha256: 'A'.repeat(64) }, { sha256: item.sha256 + '\n' }, { status: 'STAGING' }, { storagePath: 'synthetic-private' }]
  for (const change of changes) {
    for (const list of [false, true]) {
      const bad = { ...item, ...change }
      const { client } = await fixture(() => json(list ? { items: [bad], nextCursor: null } : bad))
      await assert.rejects(list ? listEvidence(caseId, null, client) : getEvidence(caseId, id, client), failure('unavailable'))
    }
  }
  for (const bad of [null, [], {}, { items: null, nextCursor: null }, { items: [], nextCursor: '' },
    { items: [], nextCursor: 'opaque' }, { items: [item], nextCursor: 'x\n' }, { items: [item], nextCursor: 2 },
    { items: [item, { ...item, id: id.toUpperCase() }], nextCursor: null },
    { items: Array.from({ length: 51 }, () => item), nextCursor: null }, { items: [], nextCursor: null, nonce: 'private' }]) {
    const { client } = await fixture(() => json(bad))
    await assert.rejects(listEvidence(caseId, null, client), failure('unavailable'))
  }
  const repeated = await fixture(() => json({ items: [item], nextCursor: 'same' }))
  await assert.rejects(listEvidence(caseId, { caseId, value: 'same' }, repeated.client), failure('unavailable'))
  const mismatched = await fixture(() => json({ ...item, id: other }))
  await assert.rejects(getEvidence(caseId, id, mismatched.client), failure('unavailable'))
})

test('evidence errors and unexpected statuses expose bounded feedback without retry', async () => {
  for (const status of [400, 401, 403, 404, 500, 503, 202]) {
    for (const list of [false, true]) {
      const payload = status === 202 ? list ? { items: [item], nextCursor: null } : item : { detail: 'synthetic-private' }
      const { client, calls } = await fixture(() => json(payload, status))
      await assert.rejects(list ? listEvidence(caseId, null, client) : getEvidence(caseId, id, client), error => {
        assert.ok(error instanceof AuthenticationError)
        if (status === 202) assert.equal(error.code, 'uncertain')
        assert.ok(!evidenceFailure(error).includes('synthetic-private'))
        if (status === 404) assert.match(evidenceFailure(error), /unavailable or you do not have access/)
        return true
      })
      assert.equal(calls.length, 3)
      assert.equal(client.getSnapshot().status, status === 401 ? 'anonymous' : 'authenticated')
    }
  }
  for (const handler of [() => { throw new Error('synthetic-private') }, () => new Response('invalid-json')]) {
    const { client, calls } = await fixture(handler)
    await assert.rejects(listEvidence(caseId, null, client), AuthenticationError)
    assert.equal(calls.length, 3)
  }
})

test('evidence sign-out aborts pending list detail headers and bodies', async () => {
  for (const list of [false, true]) for (const lateBody of [false, true]) {
    const pending = deferred<Response>(); const body = deferred<unknown>()
    const data = list ? { items: [item], nextCursor: 'opaque' } : item
    const { client, calls } = await fixture(() => lateBody ? { status: 200, ok: true, json: () => body.promise } as Response : pending.promise)
    const rejected = assert.rejects(list ? listEvidence(caseId, null, client) : getEvidence(caseId, id, client), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve)); client.signOut()
    assert.equal(calls[2].init.signal?.aborted, true)
    pending.resolve(json(data)); body.resolve(data); await rejected
    assert.equal(client.getSnapshot().status, 'anonymous')
  }
})

test('evidence account switching rejects stale successes unauthorized errors bodies and continuation cursors', async () => {
  for (const username of ['first', 'second']) for (const status of [200, 401, 403, 404, 503]) {
    const pending = deferred<Response>()
    const { client } = await fixture(() => pending.promise)
    const rejected = assert.rejects(listEvidence(caseId, { caseId, value: 'prior' }, client), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve)); await client.login(username, 'synthetic-password')
    const context = client.getSnapshot(); pending.resolve(json({ items: [item], nextCursor: 'old-account-cursor' }, status))
    await rejected; assert.equal(client.getSnapshot(), context)
  }
  const body = deferred<unknown>()
  const { client } = await fixture(() => ({ status: 200, ok: true, json: () => body.promise }) as Response)
  const rejected = assert.rejects(getEvidence(caseId, id, client), failure('cancelled'))
  await new Promise(resolve => setImmediate(resolve)); await client.login('second', 'synthetic-password')
  const context = client.getSnapshot(); body.resolve(item); await rejected
  assert.equal(client.getSnapshot(), context)
})
