import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient } from '../src/auth/client.ts'
import { availableOperations, CustodyMutation, custodyFailure, decodeHistory, decodeTransfer, getCustody, loadCustody, pendingEvent, prepareAttempt, uncertainMutation, validReason, type Operation } from '../src/evidence/custody.ts'
import { caseId, evidenceId, ownerId, recipientId, otherId, custodyPath, history, observation, receipt } from './custody-fixtures.ts'

const json = (value: unknown, status = 200, headers = {}) => new Response(JSON.stringify(value), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...headers } })
const signal = () => new AbortController().signal
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>(done => { resolve = done }); return { promise, resolve } }
async function fixture(handler: (path: string, init: RequestInit) => Response | Promise<Response> = () => json(history()), role = 'INVESTIGATOR', actor = ownerId) {
  const calls: { path: string; init: RequestInit }[] = []; let actorId = actor, custom = false, tokens = 0
  const client = new AuthenticationClient(async (input, init = {}) => {
    const path = String(input); calls.push({ path, init })
    if (path === '/api/auth/me') return json({ id: actorId, username: 'synthetic', roles: [{ authority: 'ROLE_' + role }] })
    if (path === '/api/auth/csrf' && !custom) return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-' + ++tokens })
    return handler(path, init)
  }, () => true)
  await client.login('first', 'synthetic-password')
  return { calls, client, customCsrf: () => { custom = true }, switchAccount: async () => { actorId = otherId; custom = false; await client.login('second', 'synthetic-password') } }
}

test('custody history strict mixed schema UUID null action timestamp and sequence validation', () => {
  assert.deepEqual(decodeHistory(history(1), evidenceId), history(1))
  const first = history().events[0]
  const invalid = [null, [], {}, { ...history(), private: 'hidden' }, { ...history(), custodianId: 'invalid' },
    { ...history(), version: Number.MAX_SAFE_INTEGER + 1 }, { ...history(), version: -1 },
    ...[{ action: 'UNKNOWN' }, { id: 'invalid' }, { recorded_at: '2026-02-30T12:00:00Z' }, { recorded_at: '2026-11-16T12:00:00' },
      { sequence: 1 }, { previous_custodian: ownerId }, { proposed_custodian: recipientId }, { transfer_id: otherId },
      { reason: 'bad\u0085reason' }, { evidence_id: otherId }, { actorId: ownerId }, { correlation_id: null }]
      .map(patch => ({ ...history(), events: [{ ...first, ...patch }] })),
    { ...history(), events: [] }, { ...history(1), events: [history(1).events[1]] }, { ...history(100), events: [...history(100).events, first] }]
  for (const value of invalid) assert.throws(() => decodeHistory(value, evidenceId))
  const pending = history(1).events[1]
  for (const patch of [{ proposed_custodian: null }, { transfer_id: null }, { custodian_id: recipientId }, { actor_id: recipientId }]) {
    assert.throws(() => decodeHistory({ ...history(1), events: [first, { ...pending, ...patch }] }, evidenceId))
  }
  assert.equal(decodeHistory({ ...history(), events: [{ ...first, recorded_at: '2026-11-16T16:00:00.123456+04:00' }] }, evidenceId).events[0].recorded_at.endsWith('+04:00'), true)
  assert.deepEqual(decodeHistory(history(1, 1), evidenceId, 1).events, [])
})

test('custody transfer strict schema retains original request facts and validates bounds', async () => {
  const f = await fixture(), attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
  const value = receipt(attempt)
  for (const state of ['PENDING', 'ACCEPTED', 'REJECTED', 'CANCELLED', 'EXPIRED'] as const) assert.equal(decodeTransfer({ ...value, state }).state, state)
  for (const patch of [{ expected_version: -1 }, { expected_version: Number.MAX_SAFE_INTEGER + 1 }, { state: 'UNKNOWN' }, { requester_id: recipientId },
    { expires_at: 'invalid' }, { reason: '' }, { reason: 'x'.repeat(1001) }, { reason: 'bad\nreason' }, { requesterId: ownerId }, { private: 'hidden' }]) assert.throws(() => decodeTransfer({ ...value, ...patch }))
  assert.equal(validReason('x'.repeat(1000)), true); assert.equal(validReason('😀'.repeat(501)), false)
})

test('custody history permits actual 100 event maximum above 4 KiB within scoped 512 KiB bound', async () => {
  const value = history(99), large = { ...value, events: value.events.map(event => ({ ...event, reason: '界'.repeat(1000) })) }
  const size = new TextEncoder().encode(JSON.stringify(large)).length
  assert.ok(size > 4096 && size < 524288)
  const f = await fixture(() => json(large))
  assert.equal((await getCustody(caseId, evidenceId, -1, signal(), f.client)).events.length, 100)
  const call = f.calls.at(-1)!
  assert.equal(call.init.credentials, 'omit'); assert.equal(call.init.cache, 'no-store'); assert.equal(call.init.redirect, 'error')
  assert.ok(new Headers(call.init.headers).get('Authorization')?.startsWith('Basic '))
  assert.equal(new Headers(call.init.headers).get('X-CSRF-TOKEN'), null)
})

test('custody history rejects oversized truncated encoded malformed and unscoped JSON', async () => {
  for (const response of [new Response('x'.repeat(524289), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }),
    json(history(), 200, { 'Content-Length': '524289' }), json(history(), 200, { 'Content-Length': '1' }), json(history(), 200, { 'Content-Encoding': 'gzip' }),
    json(history(), 200, { 'Cache-Control': '' }), json(history(), 200, { 'Content-Type': 'text/html' }),
    new Response(new Uint8Array([255]), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }),
    new Response('{', { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } })]) {
    const f = await fixture(() => response); await assert.rejects(getCustody(caseId, evidenceId, -1, signal(), f.client))
  }
  const f = await fixture(() => json(history()))
  for (const path of ['/api/auth/csrf', custodyPath + '/', custodyPath + '?x=1']) await assert.rejects(f.client.request(path, { responseMode: 'custody-history', maxResponseBytes: 524288, strictJson: true }))
  await assert.rejects(f.client.request(custodyPath, { method: 'POST', responseMode: 'custody-history', maxResponseBytes: 524288, strictJson: true }))
  await assert.rejects(f.client.request(custodyPath, { expectedStatus: 200, maxResponseBytes: 524288, strictJson: true }))
})

test('custody latest tail uses at most two reads and changing versions disable commands', async () => {
  for (const changed of [false, true]) {
    const f = await fixture(path => json(path === custodyPath ? history(120) : history(changed ? 121 : 120, 119)))
    const result = await loadCustody(caseId, evidenceId, signal(), f.client)
    assert.equal(result.consistent, !changed)
    assert.deepEqual(f.calls.slice(2).map(call => call.path), [custodyPath, custodyPath + '?after=119'])
    assert.equal(pendingEvent(result), null)
    assert.deepEqual(availableOperations(result, f.client.getSnapshot().identity), changed ? [] : ['request'])
  }
  const f = await fixture(() => json(history(1)))
  assert.equal((await loadCustody(caseId, evidenceId, signal(), f.client)).consistent, true)
  assert.equal(f.calls.length, 3)
  await assert.rejects(getCustody(caseId, evidenceId, Number.MAX_SAFE_INTEGER + 1, signal(), f.client))
})

test('custody mutation bodies use fresh CSRF and original receipt facts for every outcome', async () => {
  const states = { request: 'PENDING', accept: 'ACCEPTED', reject: 'REJECTED', cancel: 'CANCELLED', expire: 'EXPIRED' } as const
  for (const operation of Object.keys(states) as Operation[]) {
    const f = await fixture(() => json(receipt(attempt, states[operation])), 'INVESTIGATOR', ['accept', 'reject'].includes(operation) ? recipientId : ownerId)
    const attempt = prepareAttempt(caseId, evidenceId, observation(operation === 'request' ? 0 : 1), operation, 'Exact action reason ', recipientId, f.client)
    const mutation = new CustodyMutation(f.client)
    for (let i = 0; i < 2; i++) assert.equal((await mutation.run(attempt, signal(), () => true)).state, states[operation])
    const posts = f.calls.filter(call => call.init.method === 'POST')
    assert.equal(posts.length, 2)
    assert.deepEqual(posts[0].init.body, posts[1].init.body)
    for (const [index, call] of posts.entries()) {
      const body = JSON.parse(String(call.init.body)), headers = new Headers(call.init.headers)
      assert.deepEqual(Object.keys(body).sort(), operation === 'request' ? ['expectedVersion', 'reason', 'recipientId', 'requestId'] : ['expectedVersion', 'reason'])
      assert.equal(body.expectedVersion, operation === 'request' ? 0 : 1); assert.equal(body.reason, 'Exact action reason ')
      assert.equal(call.path, custodyPath + '/requests' + (operation === 'request' ? '' : `/${attempt.requestId}/${operation}`))
      assert.equal(headers.get('X-CSRF-TOKEN'), 'synthetic-' + (index + 2)); assert.equal(headers.get('Content-Type'), 'application/json')
      assert.equal(headers.get('Idempotency-Key'), null); assert.equal(call.init.credentials, 'same-origin')
      assert.equal(call.init.mode, 'same-origin'); assert.equal(call.init.referrerPolicy, 'no-referrer')
    }
    if (operation !== 'request') { assert.equal(receipt(attempt).expected_version, 0); assert.equal(receipt(attempt).reason, 'Request reason') }
  }
})

test('custody request replay accepts terminal receipts without inventing current custody', async () => {
  for (const state of ['ACCEPTED', 'REJECTED', 'CANCELLED', 'EXPIRED'] as const) {
    const f = await fixture(() => json(receipt(attempt, state)))
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Original', recipientId, f.client)
    assert.equal((await new CustodyMutation(f.client).run(attempt, signal(), () => true)).state, state)
    assert.equal(observation().current.custodianId, ownerId)
  }
})

test('custody lost acknowledgement retries exact immutable command with a fresh token', async () => {
  let count = 0
  const f = await fixture(() => { if (++count === 1) throw new Error('private diagnostic'); return json(receipt(attempt)) })
  const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Do not trim ', recipientId, f.client)
  const mutation = new CustodyMutation(f.client)
  await assert.rejects(mutation.run(attempt, signal(), () => true), error => uncertainMutation(error) && !custodyFailure(error, true).includes('private'))
  assert.ok(Object.isFrozen(attempt))
  await mutation.run(attempt, signal(), () => true)
  const posts = f.calls.filter(call => call.init.method === 'POST')
  assert.equal(posts.length, 2); assert.equal(posts[0].init.body, posts[1].init.body)
  assert.notEqual(new Headers(posts[0].init.headers).get('X-CSRF-TOKEN'), new Headers(posts[1].init.headers).get('X-CSRF-TOKEN'))
})

test('custody shared synchronous mutation lock prevents competing and duplicate submissions', async () => {
  const ready = deferred<void>(), response = deferred<Response>()
  const f = await fixture(() => { ready.resolve(); return response.promise })
  const cancel = prepareAttempt(caseId, evidenceId, observation(1), 'cancel', 'Cancel', '', f.client)
  const expire = prepareAttempt(caseId, evidenceId, observation(1), 'expire', 'Expire', '', f.client)
  const mutation = new CustodyMutation(f.client), first = mutation.run(cancel, signal(), () => true)
  await ready.promise
  await assert.rejects(mutation.run(cancel, signal(), () => true)); await assert.rejects(mutation.run(expire, signal(), () => true))
  assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 1)
  response.resolve(json(receipt(cancel, 'CANCELLED'))); await first
})

test('custody role and observed actor controls never substitute for backend authorization', async () => {
  for (const role of ['ADMIN', 'AUDITOR']) {
    const f = await fixture(undefined, role)
    assert.deepEqual(availableOperations(observation(), f.client.getSnapshot().identity), [])
    assert.throws(() => prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client))
    assert.equal(f.calls.length, 2)
  }
  for (const role of ['INVESTIGATOR', 'ANALYST']) {
    const f = await fixture(undefined, role, recipientId)
    assert.deepEqual(availableOperations(observation(1), f.client.getSnapshot().identity), ['accept', 'reject', 'expire'])
    assert.throws(() => prepareAttempt(caseId, evidenceId, observation(1), 'cancel', 'Wrong actor', '', f.client))
  }
  const f = await fixture()
  assert.throws(() => prepareAttempt(caseId, evidenceId, observation(), 'request', 'Self', ownerId, f.client))
  assert.throws(() => prepareAttempt(caseId, evidenceId, { ...observation(), consistent: false }, 'request', 'Stale', recipientId, f.client))
})

test('custody rejected and malformed acknowledgements expose no diagnostics and never retry', async () => {
  for (const status of [201, 202, 204, 400, 401, 403, 404, 409, 500, 503]) {
    const f = await fixture(() => status === 204 ? new Response(null, { status }) : json({ private: 'hidden' }, status))
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
    await assert.rejects(new CustodyMutation(f.client).run(attempt, signal(), () => true), error => {
      assert.ok(!custodyFailure(error, true).includes('hidden'))
      assert.equal(uncertainMutation(error), ![400, 401, 403, 404, 409].includes(status)); return true
    })
    assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 1)
  }
  for (const patch of [{ id: otherId }, { evidence_id: otherId }, { expected_version: 5 }, { reason: 'changed' }, { private: 'hidden' }]) {
    const f = await fixture(() => json({ ...receipt(attempt), ...patch }))
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Original', recipientId, f.client)
    await assert.rejects(new CustodyMutation(f.client).run(attempt, signal(), () => true), uncertainMutation)
  }
})

test('custody stale headers and late 401 cannot affect navigation or a different account', async () => {
  for (const status of [200, 401]) for (const action of ['route', 'abort', 'switch']) {
    const ready = deferred<void>(), response = deferred<Response>()
    const f = await fixture(() => { ready.resolve(); return response.promise })
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
    const controller = new AbortController(); let current = true
    const pending = assert.rejects(new CustodyMutation(f.client).run(attempt, controller.signal, () => current))
    await ready.promise
    if (action === 'route') current = false
    if (action === 'abort') controller.abort()
    if (action === 'switch') await f.switchAccount()
    const snapshot = f.client.getSnapshot()
    response.resolve(json(receipt(attempt), status)); await pending
    assert.equal(f.client.getSnapshot(), snapshot)
    assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 1)
  }
})

test('custody CSRF failure and scope changes prevent POST dispatch', async () => {
  for (const result of [json({}, 403), json({ headerName: 'Authorization', token: 'synthetic' }), json({ headerName: 'X-CSRF-TOKEN', token: 'x'.repeat(4097) })]) {
    const f = await fixture(() => result); f.customCsrf()
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
    await assert.rejects(new CustodyMutation(f.client).run(attempt, signal(), () => true))
    assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 0)
  }
  for (const status of [200, 401]) {
    const ready = deferred<void>(), response = deferred<Response>()
    const f = await fixture(() => { ready.resolve(); return response.promise }); f.customCsrf()
    const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
    let current = true
    const pending = assert.rejects(new CustodyMutation(f.client).run(attempt, signal(), () => current)); await ready.promise
    current = false; await f.switchAccount(); const snapshot = f.client.getSnapshot()
    response.resolve(json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic' }, status)); await pending
    assert.equal(f.client.getSnapshot(), snapshot); assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 0)
  }
})

test('custody bounded history body cancellation rejects stale EOF and clears readers', async () => {
  for (const action of ['abort', 'route', 'switch']) {
    const ready = deferred<void>(); let source!: ReadableStreamDefaultController<Uint8Array>, cancelled = 0, current = true
    const f = await fixture(() => new Response(new ReadableStream<Uint8Array>({
      start(controller) { source = controller; controller.enqueue(new TextEncoder().encode(JSON.stringify(history()))); ready.resolve() },
      cancel() { cancelled++ },
    }), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }))
    const controller = new AbortController()
    const pending = assert.rejects(getCustody(caseId, evidenceId, -1, controller.signal, f.client, () => current)); await ready.promise
    if (action === 'abort') controller.abort()
    if (action === 'switch') await f.switchAccount()
    if (action === 'route') { current = false; source.close() }
    await pending
    if (action !== 'route') assert.ok(cancelled > 0)
  }
})

test('custody timeout is uncertain and command and CSRF bounds remain 4 KiB', async t => {
  const ready = deferred<void>()
  const f = await fixture((_path, init) => new Promise((_resolve, reject) => {
    init.signal?.addEventListener('abort', () => reject(new Error('synthetic timeout')), { once: true }); ready.resolve()
  }))
  const attempt = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, f.client)
  t.mock.timers.enable({ apis: ['setTimeout'] })
  const pending = assert.rejects(new CustodyMutation(f.client).run(attempt, signal(), () => true), uncertainMutation)
  await ready.promise; t.mock.timers.tick(20000); await pending; t.mock.timers.reset()
  assert.equal(f.calls.filter(call => call.init.method === 'POST').length, 1)
  const valid = await fixture(() => json(receipt(longAttempt)))
  const longAttempt = prepareAttempt(caseId, evidenceId, observation(), 'request', '界'.repeat(1000), recipientId, valid.client)
  assert.ok(new TextEncoder().encode(JSON.stringify(receipt(longAttempt))).length < 4096)
  await new CustodyMutation(valid.client).run(longAttempt, signal(), () => true)
  const oversized = await fixture(() => new Response('x'.repeat(4097), { headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } }))
  const rejected = prepareAttempt(caseId, evidenceId, observation(), 'request', 'Request', recipientId, oversized.client)
  await assert.rejects(new CustodyMutation(oversized.client).run(rejected, signal(), () => true), uncertainMutation)
})
