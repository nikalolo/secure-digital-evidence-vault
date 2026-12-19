// Disposable synthetic targets only. The key arrives through the private harness pipe.
import { execFileSync } from 'node:child_process'
import { randomUUID, createCipheriv } from 'node:crypto'
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { expect } from '@playwright/test'

export async function checkEvidenceVerification({ page, context, accounts, container, storage, evidenceKey, caseId, otherCaseId, ownerId, basic, login, signOut, navigate, setStage }) {
  const require = value => { if (!value) throw new Error('Synthetic verification assertion failed') }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  require([caseId, otherCaseId, ownerId].every(value => uuid.test(value)) && /^[0-9a-f]{64}$/.test(container) && resolve(storage) === storage)
  const sql = input => execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1', '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 10000, windowsHide: true }).trim()
  const base = 'https://127.0.0.1:5173', paths = new Set()
  const tokenFor = async account => {
    const response = await context.request.get(base + '/api/auth/csrf', { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 200); const token = await response.json(); await response.dispose(); require(token.headerName === 'X-CSRF-TOKEN'); return token.token
  }
  const bytes = Buffer.from('Synthetic Stage 4D integrity fixture.\n')
  const acquire = async () => {
    const token = await tokenFor(accounts[1])
    const response = await context.request.post(base + `/api/cases/${caseId}/evidence`, { headers: { Authorization: basic(accounts[1]), 'X-CSRF-TOKEN': token, 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': 'synthetic-verify.bin', 'Idempotency-Key': randomUUID() }, data: bytes, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 201); const item = await response.json(); await response.dispose(); require(uuid.test(item.id))
    const content = JSON.parse(sql(`SELECT row_to_json(c) FROM vault.evidence_content c WHERE evidence_id='${item.id}';`))
    require(uuid.test(content.storage_id))
    const file = join(storage, content.storage_id + '.ev1'), api = `/api/cases/${caseId}/evidence/${item.id}`
    paths.add(api); paths.add(api + '/verify')
    return { item, content, file, api, path: api + '/verify' }
  }
  const post = async (account, path, expected, csrf = true) => {
    const token = csrf === true ? await tokenFor(account) : csrf
    const response = await context.request.post(base + path, { headers: { Authorization: basic(account), Accept: 'application/json', ...(token ? { 'X-CSRF-TOKEN': token } : {}) }, maxRetries: 0, maxRedirects: 0 })
    if (response.status() !== expected) {
      console.error(`Verification status mismatch: expected ${expected}, received ${response.status()}`)
      throw new Error('Synthetic verification HTTP status assertion failed')
    }
    if (expected === 401) require(response.headers()['www-authenticate'] === undefined)
    if (expected !== 200) require(!(await response.body()).includes(bytes))
    const value = expected === 200 ? await response.json() : null; await response.dispose(); return value
  }
  const snapshot = id => sql(`SELECT jsonb_build_array(${['evidence', 'evidence_content', 'evidence_ingestion', 'evidence_event', 'initial_custody', 'custody_state', 'custody_event', 'custody_transfer', 'custody_audit'].map(table => `(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.${table} t WHERE ${table === 'evidence' ? 'id' : 'evidence_id'}='${id}')`).join(',')})::text;`)
  const observation = () => page.getByRole('region', { name: 'Evidence integrity verification', exact: true })
  const control = () => observation().getByRole('button')
  const observe = async (target, account, outcome) => {
    await navigate(target.api.slice(4)); await expect(control()).toBeVisible()
    const response = page.waitForResponse(response => new URL(response.url()).pathname === target.path)
    await control().click(); const result = await response
    const headers = await result.request().allHeaders()
    require(result.status() === 200 && headers.authorization === basic(account) && headers['x-csrf-token'] && /JSESSIONID=/.test(headers.cookie ?? '') && result.request().postData() === null)
    require((await result.headerValue('cache-control'))?.includes('no-store'))
    require(JSON.stringify(await result.json()) === JSON.stringify({ outcome }))
    await expect(observation().getByRole('status')).toContainText(`Completed observation: ${outcome}.`)
    if (outcome !== 'VERIFIED') await expect(observation()).toContainText('Integrity was not confirmed')
  }
  setStage('evidence verification authorized')
  const intact = await acquire(), before = snapshot(intact.item.id), encrypted = readFileSync(intact.file)
  await observe(intact, accounts[1], 'VERIFIED')
  await signOut(); await login(accounts[2]); await observe(intact, accounts[2], 'VERIFIED')
  require(sql(`SELECT count(DISTINCT attempt_id) FROM vault.evidence_read_event WHERE evidence_id='${intact.item.id}' AND operation='VERIFY' AND outcome='VERIFIED';`) === '2')
  setStage('evidence verification denials')
  for (const account of [accounts[0], accounts[4], accounts[5]]) await post(account, intact.path, 404)
  await post(accounts[1], `/api/cases/${otherCaseId}/evidence/${intact.item.id}/verify`, 404)
  await post(accounts[1], intact.path, 403, false); await post(accounts[1], intact.path, 403, 'synthetic-invalid')
  // Valid CSRF is essential here: otherwise the earlier CSRF filter may deny
  // with 403 before authentication evaluates the inactive identity.
  const inactiveToken = await tokenFor(accounts[1])
  sql(`UPDATE vault.user_identity SET active=false WHERE id='${ownerId}';`)
  try { await post(accounts[1], intact.path, 401, inactiveToken) } finally { sql(`UPDATE vault.user_identity SET active=true WHERE id='${ownerId}';`) }
  await signOut(); await login(accounts[1]); await navigate(intact.api.slice(4)); await expect(control()).toBeVisible()
  await page.route('**' + intact.path, async route => {
    sql(`UPDATE vault.case_membership SET active=false WHERE case_id='${caseId}' AND user_id='${ownerId}';`); await route.continue()
  }, { times: 1 })
  try { await control().click(); await expect(observation().getByRole('alert')).toContainText('access is denied'); await expect(observation().getByRole('status')).toBeEmpty() }
  finally { sql(`UPDATE vault.case_membership SET active=true WHERE case_id='${caseId}' AND user_id='${ownerId}';`) }
  setStage('evidence verification challenge')
  await page.route('**' + intact.path, async route => {
    sql(`UPDATE vault.user_identity SET active=false WHERE id='${ownerId}';`); await route.continue()
  }, { times: 1 })
  const challenged = page.waitForResponse(response => new URL(response.url()).pathname === intact.path)
  try {
    await control().click(); const result = await challenged
    require(result.status() === 401 && await result.headerValue('www-authenticate') === null)
    await expect(page).toHaveURL(base + '/login')
  } finally { sql(`UPDATE vault.user_identity SET active=true WHERE id='${ownerId}';`) }
  await login(accounts[1]); await navigate(intact.api.slice(4)); await expect(control()).toBeVisible()
  setStage('evidence verification interruption and audit')
  await page.route('**' + intact.path, async route => { const response = await route.fetch({ maxRetries: 0, maxRedirects: 0 }); require(response.status() === 200); await response.dispose(); await route.abort('failed') }, { times: 1 })
  await control().click(); await expect(observation().getByRole('alert')).toContainText('could be confirmed'); await expect(observation().getByRole('status')).toBeEmpty()
  // The alert alone also appears for network failures: require the 503 and no audit row.
  const auditRows = () => sql(`SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='${intact.item.id}';`)
  const rowsBeforeFault = auditRows()
  const faulted = page.waitForResponse(response => new URL(response.url()).pathname === intact.path)
  sql('REVOKE INSERT ON vault.evidence_read_event FROM vault_runtime;')
  try { await control().click(); require((await faulted).status() === 503); await expect(observation().getByRole('alert')).toContainText('could be confirmed'); await expect(observation().getByRole('status')).toBeEmpty() }
  finally { sql('GRANT INSERT ON vault.evidence_read_event TO vault_runtime;') }
  require(auditRows() === rowsBeforeFault)
  require(sql(`SELECT count(*) FILTER(WHERE outcome='VERIFIED'),count(*) FILTER(WHERE outcome='DENIED'),count(*) FILTER(WHERE outcome='HTTP_REJECTED' AND actor_id IS NULL) FROM vault.evidence_read_event WHERE evidence_id='${intact.item.id}' AND operation='VERIFY';`) === '3|5|4')
  require(snapshot(intact.item.id) === before && readFileSync(intact.file).equals(encrypted))
  setStage('evidence verification fault observations')
  const key = Buffer.from(evidenceKey, 'base64'); require(key.length === 32)
  try {
    for (const outcome of ['MISSING', 'MISMATCH', 'AUTHENTICATION_FAILED', 'ERROR']) {
      const target = await acquire(), baseline = snapshot(target.item.id), object = readFileSync(target.file)
      if (outcome === 'MISSING') unlinkSync(target.file)
      if (outcome === 'ERROR') { object[0] ^= 1; writeFileSync(target.file, object) }
      if (outcome === 'AUTHENTICATION_FAILED') { object[object.length - 1] ^= 1; writeFileSync(target.file, object) }
      if (outcome === 'MISMATCH') {
        // Same isolated key/AAD, deliberately different synthetic plaintext, as in
        // the backend regression. This is test fixture construction, never UI crypto.
        const { item, content } = target, int = value => { const b = Buffer.alloc(4); b.writeInt32BE(value); return b }
        const nonce = Buffer.from(content.nonce.slice(2), 'hex'), size = Buffer.alloc(8); size.writeBigInt64BE(BigInt(item.byteCount))
        const fields = [item.id, caseId, item.submittedBy, item.originalFilename, item.receivedAt, item.sha256, content.storage_id, content.key_id]
        const aad = Buffer.concat([int(1), ...fields.flatMap(value => { const b = Buffer.from(value); return [int(b.length), b] }), size, nonce])
        const cipher = createCipheriv('aes-256-gcm', key, nonce); cipher.setAAD(aad)
        const wrong = Buffer.from(bytes); wrong[0] ^= 1
        writeFileSync(target.file, Buffer.concat([object.subarray(0, 16), cipher.update(wrong), cipher.final(), cipher.getAuthTag()])); wrong.fill(0)
      }
      await observe(target, accounts[1], outcome)
      require(snapshot(target.item.id) === baseline)
      require(sql(`SELECT string_agg(outcome,',' ORDER BY recorded_at,id) FROM vault.evidence_read_event WHERE evidence_id='${target.item.id}' AND operation='VERIFY';`) === 'AUTHORIZED,' + outcome)
    }
  } finally { key.fill(0) }
  require(sql(`SELECT count(*) FROM vault.evidence_read_event WHERE operation='VERIFY' AND outcome IN ('RELEASE_AUTHORIZED','SERVER_WRITE_COMPLETED','DELIVERY_FAILED');`) === '0')
  // Every completed observation has its required authorization event in the same attempt.
  require(sql(`SELECT count(*) FROM vault.evidence_read_event o WHERE o.operation='VERIFY' AND o.outcome IN ('VERIFIED','MISSING','MISMATCH','AUTHENTICATION_FAILED','ERROR') AND NOT EXISTS(SELECT 1 FROM vault.evidence_read_event a WHERE a.attempt_id=o.attempt_id AND a.operation='VERIFY' AND a.outcome='AUTHORIZED');`) === '0')
  await signOut(); await login(accounts[1]); return paths
}
