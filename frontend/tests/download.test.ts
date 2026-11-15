import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { attachmentFilename, downloadEvidence } from '../src/evidence/download.ts'

const c = 'abcdef01-abcd-abcd-abcd-abcdef012345', e = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const path = `/api/cases/${c}/evidence/${e}/download`
const headers = { 'Content-Type': 'application/octet-stream', 'Content-Length': '3', 'Content-Disposition': 'attachment; filename="sample.bin"', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }
const binary = (body: BodyInit = new Uint8Array([0, 127, 255]), extra = {}, status = 200) => new Response(body, { status, headers: { ...headers, ...extra } })
const json = (value: unknown) => new Response(JSON.stringify(value))
async function fixture(handler: (init: RequestInit) => Response | Promise<Response>, role = 'INVESTIGATOR') {
  const calls: { path: string; init: RequestInit }[] = []
  const client = new AuthenticationClient(async (input, init = {}) => {
    calls.push({ path: String(input), init })
    if (String(input) === '/api/auth/me') return json({ id: e, username: 'synthetic', roles: [{ authority: 'ROLE_' + role }] })
    if (String(input) === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic' })
    return handler(init)
  }, () => true)
  await client.login('synthetic', 'synthetic-password')
  return { client, calls }
}
const failure = (code: string) => (error: unknown) => error instanceof AuthenticationError && error.code === code
const signal = () => new AbortController().signal

test('download exact authenticated GET omits cookies CSRF body redirects and preserves binary bytes', async () => {
  for (const role of ['INVESTIGATOR', 'ANALYST']) {
    const { client, calls } = await fixture(() => binary(), role)
    const result = await downloadEvidence(c, e, 3, 'sample.bin', signal(), client)
    assert.equal(result.filename, 'sample.bin'); assert.equal(result.blob.type, 'application/octet-stream')
    assert.deepEqual(new Uint8Array(await result.blob.arrayBuffer()), new Uint8Array([0, 127, 255]))
    assert.equal(calls.length, 3)
    const call = calls[2]; assert.equal(call.path, path)
    assert.equal(call.init.method, 'GET'); assert.equal(call.init.body, undefined)
    assert.equal(call.init.credentials, 'omit'); assert.equal(call.init.mode, 'same-origin'); assert.equal(call.init.cache, 'no-store')
    assert.equal(call.init.redirect, 'error'); assert.equal(call.init.referrerPolicy, 'no-referrer')
    const h = new Headers(call.init.headers); assert.match(h.get('Authorization')!, /^Basic /)
    assert.equal(h.get('Accept'), 'application/octet-stream'); assert.equal(h.get('X-CSRF-TOKEN'), null); assert.equal(h.get('Range'), null)
  }
})
test('download filenames match backend projection and reject injection with portable fallback', () => {
  for (const [original, projected, safe] of [['odd";evil=<script>.html', 'odd__evil__script_.html', 'odd__evil__script_.html'], ['漢.bin', '_.bin', '_.bin'], ['CON.txt', 'CON.txt', 'evidence.bin'], ['...', '...', 'evidence.bin'], [' leading. ', ' leading. ', 'leading']]) {
    assert.equal(attachmentFilename(`attachment; filename="${projected}"`, original), safe)
  }
  for (const value of ['inline; filename="sample.bin"', 'attachment; filename="../sample.bin"', 'attachment; filename="sample.bin"; extra=x', 'attachment; filename="sample.bin"\n', 'attachment; filename*=UTF-8\'\'sample.bin', 'attachment; filename="wrong.bin"']) assert.throws(() => attachmentFilename(value, 'sample.bin'))
})
test('download rejects statuses malformed headers truncation overflow and unsafe targets without retry', async () => {
  for (const status of [201, 202, 206, 400, 401, 403, 404, 409, 500, 503]) {
    const { client, calls } = await fixture(() => binary('private-diagnostic', {}, status))
    await assert.rejects(downloadEvidence(c, e, 3, 'sample.bin', signal(), client), error => error instanceof AuthenticationError && !error.message.includes('private-diagnostic'))
    assert.equal(calls.length, 3)
  }
  for (const extra of [{ 'Content-Type': 'text/html' }, { 'Content-Length': '03' }, { 'Content-Length': '16777217' }, { 'Content-Disposition': 'inline' }, { 'Cache-Control': 'private' }, { 'X-Content-Type-Options': '' }, { 'Content-Range': 'bytes 0-2/3' }, { 'Content-Encoding': 'gzip' }]) {
    const { client } = await fixture(() => binary(undefined, extra))
    await assert.rejects(client.requestBinary(path, 3, signal()))
  }
  for (const body of ['', 'ab', 'abcd']) {
    const { client } = await fixture(() => binary(body))
    await assert.rejects(client.requestBinary(path, 3, signal()))
  }
  for (const name of Object.keys(headers)) {
    const h = new Headers(headers); h.delete(name)
    const missing = await fixture(() => new Response('abc', { headers: h }))
    await assert.rejects(missing.client.requestBinary(path, 3, signal()))
  }
  const { client, calls } = await fixture(() => binary())
  for (const target of [path + '?x=1', path + '/', 'https://untrusted.invalid' + path, path + '\n']) await assert.rejects(client.requestBinary(target, 3, signal()))
  for (const size of [0, -1, 1.5, 16777217]) await assert.rejects(client.requestBinary(path, size, signal()))
  assert.equal(calls.length, 2)
  for (const role of ['ADMIN', 'AUDITOR']) {
    const denied = await fixture(() => binary(), role)
    await assert.rejects(downloadEvidence(c, e, 3, 'sample.bin', signal(), denied.client), failure('forbidden'))
    assert.equal(denied.calls.length, 2)
  }
})
test('download size ceiling accepts 16 MiB and cancels a stream before excess buffering', async () => {
  const max = 16777216
  const { client } = await fixture(() => binary(new Uint8Array(max), { 'Content-Length': String(max) }))
  assert.equal((await client.requestBinary(path, max, signal())).blob.size, max)
  let cancelled = false
  const stream = new ReadableStream({ start(c) { c.enqueue(new Uint8Array(4)) }, cancel() { cancelled = true } })
  const other = await fixture(() => new Response(stream, { headers }))
  await assert.rejects(other.client.requestBinary(path, 3, signal()))
  assert.equal(cancelled, true)
})
test('download pending bodies cancel on timeout caller abort logout and account switch', async t => {
  for (const action of ['timeout', 'abort', 'logout', 'switch']) {
    let cancelled = false
    const stream = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(new Uint8Array([0])) }, cancel() { cancelled = true } })
    const { client } = await fixture(() => new Response(stream, { headers }))
    const controller = new AbortController()
    if (action === 'timeout') t.mock.timers.enable({ apis: ['setTimeout'] })
    const pending = assert.rejects(client.requestBinary(path, 3, controller.signal), failure('cancelled'))
    await new Promise(resolve => setImmediate(resolve))
    if (action === 'timeout') t.mock.timers.tick(20000)
    if (action === 'abort') controller.abort()
    if (action === 'logout') client.signOut()
    if (action === 'switch') await client.login('second', 'synthetic-password')
    const context = client.getSnapshot(); await pending
    assert.equal(client.getSnapshot(), context); assert.equal(cancelled, true)
    t.mock.timers.reset()
  }
})
test('download stale headers cannot clear another account and network errors stay bounded', async () => {
  for (const status of [200, 401]) {
    let resolve!: (response: Response) => void
    const { client } = await fixture(() => new Promise(done => { resolve = done }))
    const pending = assert.rejects(client.requestBinary(path, 3, signal()), failure('cancelled'))
    await new Promise(done => setImmediate(done)); await client.login('second', 'synthetic-password')
    const context = client.getSnapshot(); resolve(binary(undefined, {}, status)); await pending
    assert.equal(client.getSnapshot(), context)
  }
  const { client, calls } = await fixture(() => { throw new Error('private-network-detail') })
  await assert.rejects(client.requestBinary(path, 3, signal()), failure('unavailable')); assert.equal(calls.length, 3)
})
test('download concurrent requests have independent abort and body state', async () => {
  let count = 0
  const { client } = await fixture(() => ++count === 1 ? new Response(new ReadableStream(), { headers }) : binary())
  const first = new AbortController()
  const pending = assert.rejects(client.requestBinary(path, 3, first.signal), failure('cancelled'))
  const completed = await client.requestBinary(path, 3, signal()); first.abort(); await pending
  assert.equal(completed.blob.size, 3)
})
