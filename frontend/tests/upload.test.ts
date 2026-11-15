import assert from 'node:assert/strict'
import { test } from 'node:test'
import { AuthenticationClient, AuthenticationError } from '../src/auth/client.ts'
import { prepareUpload, uploadEvidence, uploadFailure, uploadFileError, UPLOAD_MAX_BYTES } from '../src/evidence/upload.ts'

const caseId = 'abcdef01-abcd-abcd-abcd-abcdef012345'
const actor = 'abcdef02-abcd-abcd-abcd-abcdef012345'
const id = 'abcdef03-abcd-abcd-abcd-abcdef012345'
const file = new File(['abc'], 'synthetic.bin')
const receipt = { id, caseId, submittedBy: actor, originalFilename: file.name, receivedAt: '2026-11-15T09:00:00.123456Z', byteCount: 3, sha256: 'ab'.repeat(32) }
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
const code = (value: string) => (error: unknown) => error instanceof AuthenticationError && error.code === value
function deferred<T>() { let resolve!: (value: T) => void; const promise = new Promise<T>(done => { resolve = done }); return { resolve, promise } }
async function fixture(handler: (path: string) => Response | Promise<Response>, role = 'INVESTIGATOR', csrfStatus = 200) {
  const calls: { path: string; init: RequestInit }[] = []
  let tokens = 0
  const client = new AuthenticationClient(async (input, init = {}) => {
    const path = String(input); calls.push({ path, init })
    if (path === '/api/auth/me') {
      const username = atob(new Headers(init.headers).get('Authorization')!.slice(6)).split(':')[0]
      return json({ id: username === 'second' ? id : actor, username, roles: [{ authority: 'ROLE_' + role }] })
    }
    if (path === '/api/auth/csrf') return json({ headerName: 'X-CSRF-TOKEN', token: 'synthetic-' + ++tokens }, tokens > 1 ? csrfStatus : 200)
    return handler(path)
  }, () => true)
  await client.login('synthetic', 'synthetic-password')
  return { client, calls }
}

test('upload raw body exact headers fresh CSRF and manual replay preserve one key and validated 201', async () => {
  const { client, calls } = await fixture(() => json(receipt, 201))
  const attempt = prepareUpload(caseId, file, client)
  assert.ok(Object.isFrozen(attempt))
  assert.deepEqual(await uploadEvidence(attempt, client), receipt)
  assert.ok(Object.isFrozen(await uploadEvidence(attempt, client)))
  const posts = calls.filter(call => call.init.method === 'POST')
  assert.equal(posts.length, 2)
  for (const { path, init } of posts) {
    assert.equal(path, `/api/cases/${caseId}/evidence`); assert.equal(init.body, file)
    assert.equal(init.credentials, 'same-origin'); assert.equal(init.cache, 'no-store'); assert.equal(init.redirect, 'error')
    const headers = new Headers(init.headers)
    assert.equal(headers.get('Content-Type'), 'application/octet-stream'); assert.equal(headers.get('X-Evidence-Filename'), file.name)
    assert.equal(headers.get('Idempotency-Key'), attempt.key); assert.match(headers.get('Authorization')!, /^Basic /)
  }
  assert.notEqual(new Headers(posts[0].init.headers).get('X-CSRF-TOKEN'), new Headers(posts[1].init.headers).get('X-CSRF-TOKEN'))
})
test('upload validates byte boundaries filenames identifiers and role without reading file bytes', async () => {
  const { client, calls } = await fixture(() => json(receipt, 201))
  assert.ok(uploadFileError(null)); assert.ok(uploadFileError(new File([], 'empty.bin')))
  assert.equal(uploadFileError(new File([new Uint8Array(UPLOAD_MAX_BYTES)], 'max.bin')), '')
  assert.ok(uploadFileError(new File([new Uint8Array(UPLOAD_MAX_BYTES + 1)], 'large.bin')))
  for (const name of ['', '.', '..', ' ', 'x\n', 'x\u007f', 'x\u0085', '漢.bin', 'x/y', 'x\\y', 'C:x', 'x'.repeat(201), ' edge', 'edge ']) assert.ok(uploadFileError(new File(['x'], name)), name)
  assert.equal(uploadFileError(new File(['x'], 'x'.repeat(200))), '')
  assert.throws(() => prepareUpload('invalid', file, client), code('badRequest'))
  for (const role of ['ADMIN', 'AUDITOR', 'ANALYST']) {
    const denied = await fixture(() => json(receipt), role)
    assert.throws(() => prepareUpload(caseId, file, denied.client), code('forbidden'))
  }
  assert.equal(calls.length, 2)
})
test('upload rejects unexpected successful statuses and malformed or mismatched receipts', async () => {
  for (const status of [200, 202]) {
    const { client } = await fixture(() => json(receipt, status))
    await assert.rejects(uploadEvidence(prepareUpload(caseId, file, client), client), code('uncertain'))
  }
  for (const value of [null, [], {}, { ...receipt, id: 'invalid' }, { ...receipt, caseId: actor }, { ...receipt, submittedBy: id },
    { ...receipt, originalFilename: 'wrong.bin' }, { ...receipt, byteCount: 4 }, { ...receipt, byteCount: '3' },
    { ...receipt, sha256: 'A'.repeat(64) }, { ...receipt, receivedAt: '2026-02-30T00:00:00Z' }, { ...receipt, receivedAt: receipt.receivedAt + '\n' }, { ...receipt, nonce: 'private' }]) {
    const { client } = await fixture(() => json(value, 201))
    await assert.rejects(uploadEvidence(prepareUpload(caseId, file, client), client), code('uncertain'))
  }
})
test('upload denials conflicts size and ambiguous failures never retry or expose diagnostics', async () => {
  for (const status of [400, 401, 403, 404, 409, 413, 415, 500, 503]) {
    const { client, calls } = await fixture(() => json({ detail: 'synthetic-private' }, status))
    await assert.rejects(uploadEvidence(prepareUpload(caseId, file, client), client), error => {
      assert.ok(error instanceof AuthenticationError); assert.ok(!uploadFailure(error).includes('synthetic-private'))
      if (status === 409) assert.match(uploadFailure(error), /STAGING\/FAILED/)
      if (status === 413) assert.match(uploadFailure(error), /file size/)
      return true
    })
    assert.equal(calls.length, 4)
  }
  const { client, calls } = await fixture(() => { throw new Error('synthetic-private') })
  const attempt = prepareUpload(caseId, file, client)
  for (let i = 0; i < 2; i++) await assert.rejects(uploadEvidence(attempt, client), code('uncertain'))
  assert.equal(calls.filter(call => call.init.method === 'POST').length, 2)
  assert.match(uploadFailure(new AuthenticationError('uncertain')), /may already have completed/)
})
test('upload failed CSRF bootstrap sends no evidence body', async () => {
  const { client, calls } = await fixture(() => json(receipt), 'INVESTIGATOR', 403)
  await assert.rejects(uploadEvidence(prepareUpload(caseId, file, client), client), code('forbidden'))
  assert.equal(calls.length, 3)
  assert.equal(calls.filter(call => call.init.method === 'POST').length, 0)
})
test('upload logout and account switching reject pending headers bodies and old unauthorized responses', async () => {
  for (const switchAccount of [false, true]) for (const status of [201, 401]) for (const lateBody of [false, true]) {
    if (lateBody && status === 401) continue // A 401 has no accepted JSON body to delay.
    const pending = deferred<Response>(); const body = deferred<unknown>()
    const { client, calls } = await fixture(() => lateBody ? { status, ok: status === 201, json: () => body.promise } as Response : pending.promise)
    const rejected = assert.rejects(uploadEvidence(prepareUpload(caseId, file, client), client), code('cancelled'))
    await new Promise(resolve => setImmediate(resolve))
    client.signOut(); if (switchAccount) await client.login('second', 'synthetic-password')
    const context = client.getSnapshot(); pending.resolve(json(receipt, status)); body.resolve(receipt)
    await rejected; assert.equal(client.getSnapshot(), context)
    assert.equal(calls.find(call => call.init.method === 'POST')?.init.signal?.aborted, true)
  }
})
test('upload attempt cannot cross authentication snapshots even for the same username', async () => {
  const { client, calls } = await fixture(() => json(receipt, 201))
  const attempt = prepareUpload(caseId, file, client)
  await client.login('synthetic', 'synthetic-password')
  await assert.rejects(uploadEvidence(attempt, client), code('cancelled'))
  assert.equal(calls.filter(call => call.init.method === 'POST').length, 0)
})
