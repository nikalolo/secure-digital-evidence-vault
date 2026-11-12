import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isAllowedBackendRequest } from '../config/proxy-policy.ts'
import { isAllowedLocalRequest } from '../config/local-boundary.ts'

const c = '00000000-0000-0000-0000-000000000001'
const e = '00000000-0000-0000-0000-000000000002'

test('explicit host and origin checks remain strict on HTTP and HTTPS', () => {
  for (const https of [true, false]) {
    const origin = `${https ? 'https' : 'http'}://127.0.0.1:5173`
    assert.ok(isAllowedLocalRequest('127.0.0.1:5173', origin, 5173, https))
    assert.ok(isAllowedLocalRequest('127.0.0.1:5173', undefined, 5173, https))
    for (const host of [undefined, 'untrusted.invalid', 'localhost:5173', '127.0.0.1:4173']) assert.ok(!isAllowedLocalRequest(host, origin, 5173, https))
    for (const other of ['null', 'https://untrusted.invalid', `${origin}.untrusted.invalid`, 'http://127.0.0.1:5173']) {
      if (other !== origin) assert.ok(!isAllowedLocalRequest('127.0.0.1:5173', other, 5173, https))
    }
  }
})

test('only supported read routes pass the foundation proxy policy', () => {
  for (const path of ['/actuator/health', '/api/auth/me', '/api/auth/csrf', '/api/cases', `/api/cases/${c}`,
    `/api/cases/${c}/evidence?limit=50&cursor=opaque`, `/api/cases/${c}/evidence/${e}`,
    `/api/cases/${c}/evidence/${e}/download`, `/api/cases/${c}/evidence/${e}/custody?after=-1`]) {
    assert.equal(isAllowedBackendRequest('GET', path), true, path)
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']) {
      assert.equal(isAllowedBackendRequest(method, path), false, `${method} ${path}`)
    }
  }
})

test('unsupported, malformed, and external targets are denied', () => {
  for (const path of ['/api', '/api/admin', '/api/cases/not-a-uuid', '/api/cases/../auth/me',
    '/api/%61uth/me', '/api/auth/me/extra',
    `/api/cases/${c}/memberships`, `/api/cases/${c}/evidence/${e}/verify`,
    '/actuator/env', '/actuator/health/db', '/actuator/health/', '//example.com/api/cases',
    'http://example.com/api/cases', '/api\\auth\\me', undefined]) {
    assert.equal(isAllowedBackendRequest('GET', path), false, path)
  }
  assert.equal(isAllowedBackendRequest(undefined, '/api/cases'), false)
})
