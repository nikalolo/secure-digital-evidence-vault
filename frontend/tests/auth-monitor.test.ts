import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
// JS helper is also used by the real browser runner.
// @ts-expect-error This deliberately small Node-only helper has no declaration file.
import { CANCELLED_INTERCEPTION, createAuthMonitor } from './integration/auth-monitor.mjs'

class Protocol extends EventEmitter {
  calls: { method: string, params: unknown }[] = []
  failure?: (method: string) => Error | undefined
  constructor(failure?: (method: string) => Error | undefined) { super(); this.failure = failure }
  send(method: string, params: unknown) {
    this.calls.push({ method, params })
    const error = this.failure?.(method)
    return error ? Promise.reject(error) : Promise.resolve({})
  }
}

const paused = { requestId: 'interception-1', request: { method: 'GET', url: 'https://127.0.0.1:5173/api/cases' } }
const settle = () => new Promise(resolve => setImmediate(resolve))

test('page-cancelled interception is counted without failing the monitor', async () => {
  const protocol = new Protocol(method => method === 'Fetch.continueRequest' ? new Error(CANCELLED_INTERCEPTION) : undefined)
  const monitor = createAuthMonitor(protocol)
  protocol.emit('Fetch.requestPaused', paused)
  protocol.emit('Fetch.requestPaused', { ...paused, requestId: 'interception-2' })
  await settle()
  assert.equal(monitor.cancelled, 2)
  assert.equal(monitor.clean(), true)
})

test('any other continue error fails the monitor, including near-miss messages', async () => {
  for (const message of ['Protocol error (Fetch.continueRequest): Invalid InterceptionId.',
    CANCELLED_INTERCEPTION + ' ', 'cdpSession.send: Protocol error (Fetch.continueRequest): Target closed.']) {
    const protocol = new Protocol(method => method === 'Fetch.continueRequest' ? new Error(message) : undefined)
    const monitor = createAuthMonitor(protocol)
    protocol.emit('Fetch.requestPaused', paused)
    await settle()
    assert.equal(monitor.cancelled, 0)
    assert.equal(monitor.failed, true)
    assert.equal(monitor.clean(), false)
  }
})

test('native challenges are counted, cancelled and fail the monitor', async () => {
  const protocol = new Protocol()
  const monitor = createAuthMonitor(protocol)
  protocol.emit('Fetch.authRequired', { requestId: 'interception-1' })
  await settle()
  assert.equal(monitor.challenges, 1)
  assert.equal(monitor.clean(), false)
  assert.deepEqual(protocol.calls, [{ method: 'Fetch.continueWithAuth',
    params: { requestId: 'interception-1', authChallengeResponse: { response: 'CancelAuth' } } }])
})

test('challenge cancellation errors stay strict even with the tolerated message', async () => {
  const protocol = new Protocol(method => method === 'Fetch.continueWithAuth' ? new Error(CANCELLED_INTERCEPTION) : undefined)
  const monitor = createAuthMonitor(protocol)
  protocol.emit('Fetch.authRequired', { requestId: 'interception-1' })
  await settle()
  assert.equal(monitor.failed, true)
  assert.equal(monitor.cancelled, 0)
})

test('paused hook runs before continuing and its failure fails the monitor', async () => {
  const protocol = new Protocol()
  const seen: string[] = []
  const monitor = createAuthMonitor(protocol, (event: typeof paused) => {
    seen.push(event.requestId)
    assert.equal(protocol.calls.length, 0)
    throw new Error('synthetic fixture failure')
  })
  protocol.emit('Fetch.requestPaused', paused)
  await settle()
  assert.deepEqual(seen, ['interception-1'])
  assert.deepEqual(protocol.calls, [{ method: 'Fetch.continueRequest', params: { requestId: 'interception-1' } }])
  assert.equal(monitor.clean(), false)
})
