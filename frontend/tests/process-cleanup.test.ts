import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { test } from 'node:test'
// JS helper is also used by the real browser runner.
// @ts-expect-error This deliberately small Node-only helper has no declaration file.
import { cleanup } from './integration/cleanup.mjs'

class Child extends EventEmitter {
  exitCode: number | null = null
  signalCode = null
  attempts = 0
  mode = 'success'
  send(_message: unknown, callback: (error: Error | null) => void) {
    this.attempts++
    if (this.mode === 'failure') { callback(new Error('synthetic-private-detail')); return }
    callback(null)
    if (this.mode === 'hang') return
    this.exitCode = this.mode === 'nonzero' ? 1 : 0
    this.emit('exit', this.exitCode)
  }
}

test('owned frontend shutdown waits for confirmed exit', async () => {
  const frontend = new Child()
  await cleanup({ frontend, browser: { close: async () => {} } })
  assert.equal(frontend.attempts, 1)
  assert.equal(frontend.exitCode, 0)
})

test('frontend termination failures fail acceptance without raw diagnostics', async () => {
  const frontend = new Child()
  frontend.mode = 'failure'
  await assert.rejects(cleanup({ frontend }), { message: 'Browser/frontend cleanup could not be confirmed' })
  assert.equal(frontend.attempts, 1)
})

test('frontend shutdown timeout fails acceptance', async () => {
  const frontend = new Child()
  frontend.mode = 'hang'
  await assert.rejects(cleanup({ frontend }, 10), { message: 'Browser/frontend cleanup could not be confirmed' })
})

test('browser close failure still attempts frontend shutdown', async () => {
  const frontend = new Child()
  await assert.rejects(cleanup({ frontend, browser: { close: async () => { throw new Error('synthetic-private-detail') } } }))
  assert.equal(frontend.exitCode, 0)
})

test('browser close timeout still attempts frontend shutdown', async () => {
  const frontend = new Child()
  await assert.rejects(cleanup({ frontend, browser: { close: () => new Promise(() => {}) } }, 10))
  assert.equal(frontend.exitCode, 0)
})

test('nonzero frontend exits are rejected and already closed children are not signalled', async () => {
  const failed = new Child()
  failed.mode = 'nonzero'
  await assert.rejects(cleanup({ frontend: failed }))
  for (const code of [0, 1]) {
    const frontend = new Child()
    frontend.exitCode = code
    if (code === 0) await cleanup({ frontend })
    else await assert.rejects(cleanup({ frontend }))
    assert.equal(frontend.attempts, 0)
  }
})
