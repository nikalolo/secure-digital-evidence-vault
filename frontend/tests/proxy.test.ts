import assert from 'node:assert/strict'
import { test } from 'node:test'
import { isAllowedBackendRequest, suppressNativeChallenge } from '../config/proxy-policy.ts'
import { isAllowedLocalRequest } from '../config/local-boundary.ts'

const c = '00000000-0000-0000-0000-000000000001'
const e = '00000000-0000-0000-0000-000000000002'

test('custody proxy permits exact history and commands with narrowly scoped challenge suppression', () => {
  const root = `/api/cases/${c}/evidence/${e}/custody`
  for (const suffix of ['', '?after=-1', '?after=0', '?after=100', '?after=9007199254740991']) {
    assert.equal(isAllowedBackendRequest('GET', root + suffix), true)
    assert.equal(suppressNativeChallenge('GET', root + suffix, 'Basic synthetic', 401), false)
    for (const method of ['POST', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE']) assert.equal(isAllowedBackendRequest(method, root + suffix), false)
  }
  for (const suffix of ['/requests', ...['accept', 'reject', 'cancel', 'expire'].map(action => `/requests/${c}/${action}`)]) {
    assert.equal(isAllowedBackendRequest('POST', root + suffix), true)
    assert.equal(suppressNativeChallenge('POST', root + suffix, 'Basic synthetic', 401), true)
    for (const method of ['GET', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE']) assert.equal(isAllowedBackendRequest(method, root + suffix), false)
    for (const extra of ['/', '?', '?after=0', '\n']) assert.equal(isAllowedBackendRequest('POST', root + suffix + extra), false)
    assert.equal(suppressNativeChallenge('POST', root + suffix, 'Bearer synthetic', 401), false)
    assert.equal(suppressNativeChallenge('POST', root + suffix, 'Basic synthetic', 403), false)
  }
  for (const suffix of ['/', '?', '?after=-2', '?after=01', '?after=+1', '?after=1.0', '?after=9007199254740992', '?after=0&after=1', '?after=0&x=1', '?after=%31', '/requests/' + c, '/requests/' + c + '/take', '/requests/invalid/accept']) {
    for (const method of ['GET', 'POST']) assert.equal(isAllowedBackendRequest(method, root + suffix), false, suffix)
  }
  assert.equal(isAllowedBackendRequest('GET', root.replace('/custody', '/%63ustody')), false)
  assert.equal(isAllowedBackendRequest('POST', root.replace(e, 'invalid') + '/requests'), false)
})

test('download proxy permits only canonical UUID GET without suppressing authentication challenges', () => {
  const path = `/api/cases/${c}/evidence/${e}/download`
  assert.equal(isAllowedBackendRequest('GET', path), true)
  assert.equal(suppressNativeChallenge('GET', path, 'Basic synthetic', 401), false)
  for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'get', undefined]) assert.equal(isAllowedBackendRequest(method, path), false)
  for (const target of [path + '/', path + '?', path + '?x=1', path + '\n', path.replace('/download', '/%64ownload'), path.replace(c, 'invalid'), path.replace(e, 'invalid'), path.replace('/download', '/verify'), path.replace('/download', '/custody/')]) {
    assert.equal(isAllowedBackendRequest('GET', target), false)
  }
})

test('native Basic challenge suppression is limited to explicit Basic cookie-bearing UI denials', () => {
  for (const path of ['/api/auth/csrf', '/api/cases', `/api/cases/${c}`, '/api/auth/me', '/actuator/health',
    '/api/cases/', '/api/cases?x=1', '/api/auth/csrf/', '/api/auth/csrf?x=1', `/api/cases/${c}/memberships`, undefined]) {
    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', undefined]) {
      for (const authorization of ['Basic synthetic-placeholder', 'Bearer synthetic-placeholder', '', undefined]) {
        for (const status of [200, 201, 400, 401, 403, 404, 409, 500, undefined]) {
          assert.equal(suppressNativeChallenge(method, path, authorization, status),
            status === 401 && authorization === 'Basic synthetic-placeholder' &&
            (method === 'GET' && path === '/api/auth/csrf' || method === 'POST' && (path === '/api/cases' || path === `/api/cases/${c}/memberships`)))
        }
      }
    }
  }
})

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

test('HTTP2 Host and authority must each match the exact local boundary', () => {
  for (const [port, https] of [[5173, true], [5173, false], [4173, false]] as const) {
    const host = `127.0.0.1:${port}`
    const origin = `${https ? 'https' : 'http'}://${host}`
    assert.ok(isAllowedLocalRequest(undefined, origin, port, https, host))
    assert.ok(isAllowedLocalRequest(host, origin, port, https, host))
    assert.ok(isAllowedLocalRequest(host, undefined, port, https))
    for (const invalid of [undefined, null, '', 'untrusted.invalid', 'localhost:5173', '127.0.0.1',
      `${host} `, ` ${host}`, `${host}\n`, `${host}\t`, `${host}.untrusted.invalid`, `${host}@untrusted.invalid`,
      '127.0.0.1:05173', '127.0.0.1:4174', [host], `${host},${host}`, `https://${host}`]) {
      if (invalid !== undefined) {
        assert.ok(!isAllowedLocalRequest(host, origin, port, https, invalid))
        assert.ok(!isAllowedLocalRequest(invalid, origin, port, https, host))
      }
      assert.ok(!isAllowedLocalRequest(undefined, origin, port, https, invalid))
    }
    for (const invalid of ['null', 'https://untrusted.invalid', `${origin}/`, `${origin}\n`, [origin]]) {
      assert.ok(!isAllowedLocalRequest(host, invalid, port, https, host))
    }
  }
})

test('only supported read routes pass the foundation proxy policy', () => {
  for (const path of ['/actuator/health', '/api/auth/me', '/api/auth/csrf', '/api/cases', `/api/cases/${c}`]) {
    assert.equal(isAllowedBackendRequest('GET', path), true, path)
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']) {
      assert.equal(isAllowedBackendRequest(method, path), method === 'POST' && path === '/api/cases', `${method} ${path}`)
    }
  }
})

test('unsupported, malformed, and external targets are denied', () => {
  for (const path of ['/api', '/api/admin', '/api/cases/not-a-uuid', '/api/cases/../auth/me',
    '/api/%61uth/me', '/api/auth/me/extra',
    `/api/cases/${c}/memberships/`, `/api/cases/${c}/memberships?x=1`, `/api/cases/${c}/memberships\n`,
    `/api/cases/${c}/memberships/extra`, `/api/cases/${c}/memberships/${e}`, `/api/cases/${c}/evidence/${e}/verify/`,
    `/api/cases/${c}/evidence/`, `/api/cases/${c}/evidence/${e}?x=1`,
    `/api/cases/${c}/evidence/${e}/download?x=1`, `/api/cases/${c}/evidence/${e}/custody?after=-2`,
    '/api/cases?limit=100', '/api/cases?', `/api/cases/${c}?page=2`, '/api/cases/',
    '/api/auth/me?extra=1', '/api/cases#fragment', '/actuator/health?extra=1',
    '/api/cases\n', `/api/cases/${c}\n`, '/api/auth/me\n', '/api/cases\t',
    '/actuator/env', '/actuator/health/db', '/actuator/health/', '//example.com/api/cases',
    'http://example.com/api/cases', '/api\\auth\\me', undefined]) {
    for (const method of ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']) assert.equal(isAllowedBackendRequest(method, path), false, path)
  }
  assert.equal(isAllowedBackendRequest(undefined, '/api/cases'), false)
})

test('evidence proxy allows only metadata GETs and bounded canonical pagination without challenge suppression', () => {
  const caseId = 'abcdef01-abcd-abcd-abcd-abcdef012345'
  for (const id of [caseId, caseId.toUpperCase()]) {
    const path = `/api/cases/${id}/evidence`
    for (const suffix of ['', `/${e}`, '?limit=1', '?limit=50', '?limit=100', '?cursor=opaque_A-9', '?limit=50&cursor=opaque_A-9']) {
      assert.equal(isAllowedBackendRequest('GET', path + suffix), true)
      assert.equal(suppressNativeChallenge('GET', path + suffix, 'Basic synthetic', 401), false)
      for (const method of ['POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) assert.equal(isAllowedBackendRequest(method, path + suffix), method === 'POST' && suffix === '')
    }
    for (const suffix of ['/', '?', '?limit=0', '?limit=101', '?limit=050', '?limit=-1', '?cursor=', '?cursor=x=',
      '?cursor=' + 'x'.repeat(201), '?limit=50&limit=50', '?limit=50&cursor=x&extra=1', '?cursor=x&limit=50',
      '?cursor=x%0a', '?cursor=x\n', '?limit=50#x', `/${e}/download?x=1`, `/${e}/verify`, `/${e}/custody?after=-2`, `/${e}?limit=50`]) {
      assert.equal(isAllowedBackendRequest('GET', path + suffix), false, suffix)
    }
  }
  for (const path of ['/api/cases/invalid/evidence', `/api/cases/${c}/evidence/invalid`, `/api/cases/${c}/%65vidence`]) assert.equal(isAllowedBackendRequest('GET', path), false)
})

test('upload proxy allows only exact UUID POST and narrowly suppresses its Basic 401', () => {
  for (const id of [c, c.toUpperCase()]) {
    const path = `/api/cases/${id}/evidence`
    assert.equal(isAllowedBackendRequest('POST', path), true)
    assert.equal(suppressNativeChallenge('POST', path, 'Basic synthetic', 401), true)
    for (const status of [201, 403, 404, 409, 413, 503]) assert.equal(suppressNativeChallenge('POST', path, 'Basic synthetic', status), false)
    for (const suffix of ['/', '?limit=50', '?x=1', '\n', `/${e}`, `/${e}/verify/`, `/${e}/download`, `/${e}/custody`]) {
      assert.equal(isAllowedBackendRequest('POST', path + suffix), false)
      assert.equal(suppressNativeChallenge('POST', path + suffix, 'Basic synthetic', 401), false)
    }
    for (const method of ['PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']) assert.equal(isAllowedBackendRequest(method, path), false)
  }
})

 test('membership proxy permits only the exact UUID POST and keeps all other methods denied', () => {
   for (const id of [c, c.toUpperCase()]) {
     const path = `/api/cases/${id}/memberships`
     assert.equal(isAllowedBackendRequest('POST', path), true)
     for (const method of ['GET', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE', 'post', undefined]) assert.equal(isAllowedBackendRequest(method, path), false)
   }
   for (const path of ['/api/cases/invalid/memberships', '/api/cases/memberships', `/api/cases/${c}/%6demberships`, `/api/cases/${c}/memberships#x`]) {
     assert.equal(isAllowedBackendRequest('POST', path), false)
     assert.equal(suppressNativeChallenge('POST', path, 'Basic synthetic', 401), false)
   }
 })


test('verification proxy allows only canonical POST and cookie-bearing Basic 401 suppression', () => {
  for (const id of [c, c.toUpperCase()]) {
    const path = `/api/cases/${id}/evidence/${e}/verify`
    assert.equal(isAllowedBackendRequest('POST', path), true)
    assert.equal(suppressNativeChallenge('POST', path, 'Basic synthetic', 401), true)
    for (const method of ['GET', 'HEAD', 'OPTIONS', 'PUT', 'PATCH', 'DELETE', 'post', undefined]) {
      assert.equal(isAllowedBackendRequest(method, path), false)
      assert.equal(suppressNativeChallenge(method, path, 'Basic synthetic', 401), false)
    }
    for (const suffix of ['/', '?', '?x=1', '#x', '\n', '/extra']) {
      assert.equal(isAllowedBackendRequest('POST', path + suffix), false)
      assert.equal(suppressNativeChallenge('POST', path + suffix, 'Basic synthetic', 401), false)
    }
    for (const target of [path.replace('/verify', '/%76erify'), path.replace(e, 'invalid'), path.replace(id, 'invalid')]) assert.equal(isAllowedBackendRequest('POST', target), false)
    for (const status of [200, 400, 403, 404, 409, 503]) assert.equal(suppressNativeChallenge('POST', path, 'Basic synthetic', status), false)
    for (const auth of [undefined, '', 'Bearer synthetic']) assert.equal(suppressNativeChallenge('POST', path, auth, 401), false)
  }
})
