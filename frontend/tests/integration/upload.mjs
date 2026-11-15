// Synthetic upload only. Never retrieve evidence bytes or expose crypto fields.
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { expect } from '@playwright/test'

export async function checkEvidenceUpload({ page, context, accounts, container, storage, caseId, otherCaseId, ownerId, basic, login, signOut, navigate, setStage }) {
  const require = condition => { if (!condition) throw new Error('Synthetic upload assertion failed') }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  require([caseId, otherCaseId, ownerId].every(value => uuid.test(value)) && /^[0-9a-f]{64}$/.test(container))
  require(typeof storage === 'string' && resolve(storage) === storage)
  const sql = input => execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1', '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 10_000 }).trim()
  const api = `/api/cases/${caseId}/evidence`
  const bytes = Buffer.from('Synthetic Stage 4B acceptance bytes.\n')
  const digest = createHash('sha256').update(bytes).digest('hex')
  const name = 'synthetic-upload.bin'
  setStage('evidence upload')
  const before = Number(sql(`SELECT count(*) FROM vault.evidence WHERE case_id='${caseId}';`))
  let key; let posts = 0
  // The backend accepts this acquisition, but the first response is lost. The
  // UI must offer explicit same-key retry rather than inventing success.
  await page.route('**' + api, async route => {
    if (route.request().method() !== 'POST') return route.continue()
    key = route.request().headers()['idempotency-key']; posts++
    require(uuid.test(key))
    const response = await route.fetch({ maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 201); await response.dispose()
    await route.abort('failed')
  }, { times: 1 })
  await navigate(`/cases/${caseId}/evidence/upload`)
  await page.getByLabel('Evidence file (required)', { exact: true }).setInputFiles({ name, mimeType: 'application/octet-stream', buffer: bytes })
  await page.getByRole('button', { name: 'Upload evidence', exact: true }).click()
  await expect(page.getByRole('alert')).toContainText('may already have completed')
  const completed = page.waitForResponse(response => response.request().method() === 'POST' && new URL(response.url()).pathname === api)
  await page.getByRole('button', { name: 'Retry same upload' }).click()
  const result = await completed; require(result.status() === 201 && result.request().headers()['idempotency-key'] === key)
  const item = await result.json()
  require(Object.keys(item).sort().join(',') === 'byteCount,caseId,id,originalFilename,receivedAt,sha256,submittedBy')
  require(uuid.test(item.id) && item.caseId === caseId && item.submittedBy === ownerId && item.originalFilename === name && item.byteCount === bytes.length && item.sha256 === digest)
  await expect(page.getByRole('region', { name: 'Upload receipt' })).toContainText(digest)
  require(posts === 1 && Number(sql(`SELECT count(*) FROM vault.evidence WHERE case_id='${caseId}';`)) === before + 1)
  const post = async (account, path, data, requestKey = randomUUID(), csrf = true, expected = 404) => {
    const tokenResponse = await context.request.get('https://127.0.0.1:5173/api/auth/csrf', { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(tokenResponse.status() === 200); const token = await tokenResponse.json(); await tokenResponse.dispose()
    const response = await context.request.post('https://127.0.0.1:5173' + path, { headers: { Authorization: basic(account), 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': name, 'Idempotency-Key': requestKey, ...(csrf ? { 'X-CSRF-TOKEN': token.token } : {}) }, data, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === expected); await response.dispose()
  }
  setStage('evidence upload boundaries')
  await post(accounts[1], api, Buffer.from('different'), key, true, 409)
  await post(accounts[1], api, bytes, randomUUID(), false, 403)
  await post(accounts[1], api, Buffer.alloc(0), randomUUID(), true, 400)
  await post(accounts[1], api, Buffer.alloc(10485761), randomUUID(), true, 413)
  for (const account of [accounts[0], accounts[2], accounts[4]]) await post(account, api, bytes)
  await post(accounts[3], `/api/cases/${otherCaseId}/evidence`, bytes)
  const tokenResponse = await context.request.get('https://127.0.0.1:5173/api/auth/csrf', { headers: { Authorization: basic(accounts[1]) } })
  const token = await tokenResponse.json(); await tokenResponse.dispose()
  const session = (await context.cookies()).find(cookie => cookie.name === 'JSESSIONID'); require(Boolean(session))
  sql(`UPDATE vault.user_identity SET active=false WHERE id='${ownerId}';`)
  try {
    const headers = { Authorization: basic(accounts[1]), Cookie: `JSESSIONID=${session.value}`, 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': name, 'Idempotency-Key': randomUUID(), 'X-CSRF-TOKEN': token.token }
    const edge = await context.request.post('https://127.0.0.1:5173' + api, { headers, data: bytes, maxRetries: 0, maxRedirects: 0 })
    require(edge.status() === 401 && edge.headers()['www-authenticate'] === undefined); await edge.dispose()
    const upstream = await context.request.post('http://127.0.0.1:8080' + api, { headers, data: bytes, maxRetries: 0, maxRedirects: 0 })
    require(upstream.status() === 401 && upstream.headers()['www-authenticate'] === 'Basic realm="Realm"'); await upstream.dispose()
  } finally { sql(`UPDATE vault.user_identity SET active=true WHERE id='${ownerId}';`) }
  setStage('evidence upload persistence')
  const persisted = sql(`SELECT c.storage_id,i.state,(SELECT count(*) FROM vault.evidence_event WHERE evidence_id=e.id),(SELECT count(*) FROM vault.initial_custody WHERE evidence_id=e.id AND custodian_id='${ownerId}'),e.sha256,e.byte_count FROM vault.evidence e JOIN vault.evidence_content c ON c.evidence_id=e.id JOIN vault.evidence_ingestion i ON i.evidence_id=e.id WHERE e.id='${item.id}';`).split('|')
  require(uuid.test(persisted[0]) && persisted.slice(1).join('|') === `READY|2|1|${digest}|${bytes.length}`)
  // Private fixture inspection only; storage ID never leaves this function and
  // no key or nonce field is queried/logged. Ingestion authenticates persisted bytes.
  const ciphertext = readFileSync(join(storage, persisted[0] + '.ev1'))
  require(ciphertext.length === bytes.length + 32 && ciphertext.subarray(0, 4).equals(Buffer.from([69, 86, 0, 1])) && !ciphertext.includes(bytes))
  require(Number(sql(`SELECT count(*) FROM vault.evidence WHERE case_id='${caseId}';`)) === before + 1)
  require(sql(`SELECT count(*) FROM vault.security_event WHERE case_id IN ('${caseId}','${otherCaseId}') AND action='EVIDENCE_INGEST_DENIED';`) === '4')
  await signOut(); await login(accounts[1])
}
