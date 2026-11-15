import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { verificationOutcomes, verificationDescriptions, verificationFailure, verifyEvidence } from '../src/evidence/verify.ts'

const c = 'abcdef01-abcd-abcd-abcd-abcdef012345', e = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const second = 'abcdef03-abcd-abcd-abcd-abcdef012345', path = `/api/cases/${c}/evidence/${e}/verify`
const json = (value: unknown, status = 200, headers = {}) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } })
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>(done => { resolve = done }); return { resolve, promise } }
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
async function fixture(handler: (path: string, init: RequestInit) => Response | Promise<Response> = () => json({ outcome: 'VERIFIED' }), role = 'INVESTIGATOR') {
  const calls: { path: string; init: RequestInit }[] = []
  let username = 'first', tokens = 0, custom = false
  const client = new AuthenticationClient(async (input, init = {}) => {
    const target = String(input); calls.push({ path: target, init })
    if (target === '/api/auth/me') return json({ id: username === 'first' ? c : second, username, roles: [{ authority: 'ROLE_' + role }] })
    if (target === '/api/auth/csrf' && !custom) return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-' + ++tokens })
    return handler(target, init)
  }, () => true)
  await client.login('first', 'synthetic-password')
  return { client, calls, customCsrf: () => { custom = true }, switchAccount: async () => { username = 'second'; custom = false; await client.login('second', 'synthetic-password') } }
}
const signal = () => new AbortController().signal

test('verification exact empty POST uses explicit Basic fresh session CSRF and all five outcomes', async () => {
  for (const role of ['INVESTIGATOR', 'ANALYST']) for (const outcome of verificationOutcomes) {
    const { client, calls } = await fixture(() => json({ outcome }), role)
    for (let i = 0; i < 2; i++) assert.equal(await verifyEvidence(c, e, signal(), client), outcome)
    assert.deepEqual(calls.map(call => call.path), ['/api/auth/me', '/api/auth/csrf', '/api/auth/csrf', path, '/api/auth/csrf', path])
    for (const [i, { init }] of calls.entries()) if (i >= 2) {
      const h = new Headers(init.headers)
      assert.equal(h.get('Authorization'), 'Basic ' + btoa('first:synthetic-password'))
      assert.equal(init.credentials, 'same-origin'); assert.equal(init.mode, 'same-origin'); assert.equal(init.cache, 'no-store')
      assert.equal(init.redirect, 'error'); assert.equal(init.referrerPolicy, 'no-referrer'); assert.equal(init.body, undefined)
      assert.equal(h.get('Accept'), 'application/json'); assert.equal(h.get('Content-Type'), null)
      assert.equal(h.get('Idempotency-Key'), null); assert.equal(h.get('X-Evidence-Filename'), null)
      if (init.method === 'POST') assert.equal(h.get('X-CSRF-TOKEN'), i === 3 ? 'synthetic-2' : 'synthetic-3')
    }
    assert.match(verificationDescriptions[outcome], outcome === 'VERIFIED' ? /for this observation/ : /Integrity was not confirmed/)
  }
})

test('verification strict schema headers statuses and byte bounds fail without diagnostics or retry', async () => {
  for (const value of [null, [], {}, { outcome: 'UNKNOWN' }, { outcome: 'VERIFIED', private: 'secret' }, { outcome: 1 }, { outcome: null }]) {
    const { client, calls } = await fixture(() => json(value)); await assert.rejects(verifyEvidence(c, e, signal(), client)); assert.equal(calls.length, 4)
  }
  for (const status of [201, 202, 204, 206, 400, 401, 403, 404, 409, 500, 503]) {
    const { client, calls } = await fixture(() => status === 204 ? new Response(null, { status }) : json({ private: 'sensitive' }, status))
    await assert.rejects(verifyEvidence(c, e, signal(), client), error => !verificationFailure(error).includes('sensitive'))
    assert.equal(calls.length, 4); if (status === 401) assert.equal(client.getSnapshot().status, 'anonymous')
  }
  for (const headers of [{ 'Content-Type': 'text/html' }, { 'Content-Type': '' }, { 'Cache-Control': '' }, { 'Content-Encoding': 'gzip' }, { 'Content-Range': 'bytes 0-1/2' }, { 'Content-Length': '4097' }, { 'Content-Length': '01' }, { 'Content-Length': '1' }]) {
    const { client } = await fixture(() => json({ outcome: 'VERIFIED' }, 200, headers)); await assert.rejects(verifyEvidence(c, e, signal(), client))
  }
  for (const body of ['{', 'x'.repeat(4097), new Uint8Array([255])]) {
    const { client } = await fixture(() => new Response(body, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }))
    await assert.rejects(verifyEvidence(c, e, signal(), client))
  }
})

test('verification failed invalid and cancelled CSRF never dispatches POST', async () => {
  for (const response of [json({}, 403), json({ headerName: 'Authorization', token: 'synthetic' }), json({ headerName: 'X-CSRF-TOKEN', token: '' })]) {
    const f = await fixture(() => response); f.customCsrf()
    await assert.rejects(verifyEvidence(c, e, signal(), f.client)); assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 0)
  }
  for (const status of [200, 401]) for (const action of ['abort', 'scope', 'switch']) {
    const ready = deferred<void>(), headers = deferred<Response>(), f = await fixture(() => { ready.resolve(); return headers.promise })
    f.customCsrf(); const controller = new AbortController(); let current = true
    const pending = assert.rejects(verifyEvidence(c, e, controller.signal, f.client, () => current), failure('cancelled')); await ready.promise
    if (action === 'abort') controller.abort()
    if (action === 'scope') current = false
    if (action === 'switch') await f.switchAccount()
    const snapshot = f.client.getSnapshot()
    headers.resolve(json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic' }, status)); await pending
    assert.equal(f.client.getSnapshot(), snapshot)
    assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 0)
  }
})

test('verification header timeouts and CSRF network failure stop without automatic retry', async t => {
  for (const phase of ['csrf', 'post']) {
    const ready = deferred<void>()
    const f = await fixture((_path, init) => new Promise((_resolve, reject) => {
      init.signal?.addEventListener('abort', () => reject(new Error('synthetic abort')), { once: true }); ready.resolve()
    }))
    if (phase === 'csrf') f.customCsrf()
    t.mock.timers.enable({ apis: ['setTimeout'] })
    const pending = assert.rejects(verifyEvidence(c, e, signal(), f.client), failure('cancelled'))
    await ready.promise; t.mock.timers.tick(20000); await pending; t.mock.timers.reset()
    assert.equal(f.calls.filter(call => call.init.method === 'POST').length, phase === 'csrf' ? 0 : 1)
  }
  const f = await fixture(() => { throw new Error('private network diagnostic') }); f.customCsrf()
  await assert.rejects(verifyEvidence(c, e, signal(), f.client)); assert.equal(f.calls.length, 3)
})

test('verification stale headers and 401 cannot clear distinct accounts or a new route', async () => {
  for (const status of [200, 401]) for (const action of ['route', 'abort', 'logout', 'switch']) {
    const ready = deferred<void>(), headers = deferred<Response>(), f = await fixture(() => { ready.resolve(); return headers.promise })
    const controller = new AbortController(); let current = true
    const pending = assert.rejects(verifyEvidence(c, e, controller.signal, f.client, () => current), failure('cancelled')); await ready.promise
    if (action === 'route') current = false
    if (action === 'abort') controller.abort()
    if (action === 'logout') f.client.signOut()
    if (action === 'switch') { await f.switchAccount(); assert.equal(f.client.getSnapshot().identity?.id, second) }
    const snapshot = f.client.getSnapshot(); headers.resolve(json({ outcome: 'VERIFIED' }, status)); await pending
    assert.equal(f.client.getSnapshot(), snapshot)
  }
})

test('verification bounded JSON consumption cancels through EOF timeout logout and account changes', async t => {
  for (const phase of ['csrf', 'post']) for (const action of ['abort', 'logout', 'switch', 'timeout', 'scope']) {
    const reading = deferred<void>(); let cancelled = false, current = true
    const stream = new ReadableStream<Uint8Array>({ pull(controller) { controller.enqueue(new TextEncoder().encode('{')); reading.resolve(); return new Promise(() => {}) }, cancel() { cancelled = true } }, { highWaterMark: 0 })
    const f = await fixture(() => new Response(stream, { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }))
    if (phase === 'csrf') f.customCsrf()
    const controller = new AbortController()
    if (action === 'timeout') t.mock.timers.enable({ apis: ['setTimeout'] })
    const pending = assert.rejects(verifyEvidence(c, e, controller.signal, f.client, () => current), failure('cancelled')); await reading.promise
    if (action === 'abort') controller.abort()
    if (action === 'logout') f.client.signOut()
    if (action === 'switch') await f.switchAccount()
    if (action === 'timeout') t.mock.timers.tick(20000)
    if (action === 'scope') { current = false; controller.abort() }
    await pending; assert.equal(cancelled, true)
    if (phase === 'csrf') assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 0)
    t.mock.timers.reset()
  }
})

test('verification network loss overflow and independent concurrent operations never retry', async () => {
  const lost = await fixture(() => { throw new Error('private') }); await assert.rejects(verifyEvidence(c, e, signal(), lost.client))
  assert.equal(lost.calls.length, 4)
  let cancelled = false
  const excess = await fixture(() => new Response(new ReadableStream({ start(c) { c.enqueue(new Uint8Array(4097)) }, cancel() { cancelled = true } }), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }))
  await assert.rejects(verifyEvidence(c, e, signal(), excess.client)); assert.equal(cancelled, true)
  let calls = 0
  const f = await fixture(() => ++calls === 1 ? new Response(new ReadableStream(), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }) : json({ outcome: 'VERIFIED' }))
  const controller = new AbortController(), first = assert.rejects(verifyEvidence(c, e, controller.signal, f.client), failure('cancelled'))
  assert.equal(await verifyEvidence(c, e, signal(), f.client), 'VERIFIED'); controller.abort(); await first
})

test('verification invalid identifiers and ineligible roles do not dispatch any operation', async () => {
  for (const role of ['ADMIN', 'AUDITOR']) {
    const f = await fixture(undefined, role); await assert.rejects(verifyEvidence(c, e, signal(), f.client), failure('forbidden')); assert.equal(f.calls.length, 2)
  }
  const f = await fixture()
  for (const [caseId, evidenceId] of [['invalid', e], [c, e + '/'], [c, e + '?x=1']]) await assert.rejects(verifyEvidence(caseId, evidenceId, signal(), f.client))
  assert.equal(f.calls.length, 2)
})
