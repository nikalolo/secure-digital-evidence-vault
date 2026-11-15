// Real synthetic acquisition only; all output and cleanup remain owned by the harness.
import { execFileSync } from 'node:child_process'
import { randomUUID, createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { expect } from '@playwright/test'

export async function checkEvidenceDownload({ page, context, accounts, container, storage, caseId, otherCaseId, ownerId, basic, login, signOut, navigate, setStage }) {
  const require = value => { if (!value) throw new Error('Synthetic download assertion failed') }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  require([caseId, otherCaseId, ownerId].every(value => uuid.test(value)) && /^[0-9a-f]{64}$/.test(container) && resolve(storage) === storage)
  const sql = input => execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1', '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 10000, windowsHide: true }).trim()
  setStage('evidence download acquisition')
  const bytes = Buffer.from('Synthetic Stage 4C original bytes.\n'), name = 'synthetic-download.bin'
  const tokenResponse = await context.request.get('https://127.0.0.1:5173/api/auth/csrf', { headers: { Authorization: basic(accounts[1]) } })
  require(tokenResponse.status() === 200); const token = await tokenResponse.json(); await tokenResponse.dispose()
  const upload = await context.request.post(`https://127.0.0.1:5173/api/cases/${caseId}/evidence`, { headers: { Authorization: basic(accounts[1]), 'X-CSRF-TOKEN': token.token, 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': name, 'Idempotency-Key': randomUUID() }, data: bytes, maxRetries: 0, maxRedirects: 0 })
  require(upload.status() === 201); const item = await upload.json(); await upload.dispose(); require(uuid.test(item.id) && item.sha256 === createHash('sha256').update(bytes).digest('hex'))
  const api = `/api/cases/${caseId}/evidence/${item.id}`, path = api + '/download'
  const storageId = sql(`SELECT storage_id FROM vault.evidence_content WHERE evidence_id='${item.id}';`); require(uuid.test(storageId))
  const ciphertext = () => readFileSync(join(storage, storageId + '.ev1'))
  const originalCiphertext = ciphertext()
  const snapshot = () => sql(`SELECT jsonb_build_array(${['evidence', 'evidence_content', 'evidence_ingestion', 'evidence_event', 'initial_custody', 'custody_state', 'custody_event', 'custody_transfer', 'custody_audit'].map(table => `(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.${table} t WHERE ${table === 'evidence' ? 'id' : 'evidence_id'}='${item.id}')`).join(',')})::text;`)
  const before = snapshot()
  const counts = () => sql(`SELECT count(*) FILTER(WHERE outcome='AUTHORIZED'),count(*) FILTER(WHERE outcome='VERIFIED'),count(*) FILTER(WHERE outcome='RELEASE_AUTHORIZED'),count(*) FILTER(WHERE outcome='SERVER_WRITE_COMPLETED') FROM vault.evidence_read_event WHERE evidence_id='${item.id}' AND operation='DOWNLOAD';`)
  setStage('evidence download authorized')
  for (const account of [accounts[1], accounts[2]]) {
    if (account !== accounts[1]) { await signOut(); await login(account) }
    await navigate(api.slice(4)); const control = page.getByRole('button', { name: 'Download evidence', exact: true }); await expect(control).toBeVisible()
    const response = page.waitForResponse(response => new URL(response.url()).pathname === path)
    const downloaded = page.waitForEvent('download'); await control.click()
    const result = await response; require(result.status() === 200 && result.request().headers().authorization === basic(account) && result.request().headers()['x-csrf-token'] === undefined && result.request().headers().cookie === undefined)
    const download = await downloaded; require(download.suggestedFilename() === name)
    const stream = await download.createReadStream(); const chunks = []; for await (const chunk of stream) chunks.push(chunk)
    require(Buffer.concat(chunks).equals(bytes)); await download.delete()
    await expect(page.getByRole('region', { name: 'Evidence download', exact: true }).getByRole('status')).toContainText('saving is not confirmed')
  }
  await expect.poll(counts).toBe('2|2|2|2')
  setStage('evidence download denials')
  const denied = async (account, target, expected) => {
    const result = await context.request.get('https://127.0.0.1:5173' + target, { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(result.status() === expected && result.headers()['content-disposition'] === undefined && !(await result.body()).includes(bytes)); await result.dispose()
  }
  for (const account of [accounts[0], accounts[4], accounts[5]]) await denied(account, path, 404)
  await denied(accounts[1], `/api/cases/${otherCaseId}/evidence/${item.id}/download`, 404)
  sql(`UPDATE vault.user_identity SET active=false WHERE id='${ownerId}';`)
  try { await denied(accounts[1], path, 401) } finally { sql(`UPDATE vault.user_identity SET active=true WHERE id='${ownerId}';`) }
  require(sql(`SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='${item.id}' AND operation='DOWNLOAD' AND outcome='DENIED';`) === '4')
  require(sql(`SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='${item.id}' AND outcome='HTTP_REJECTED' AND actor_id IS NULL;`) === '1')
  await signOut(); await login(accounts[1]); await navigate(api.slice(4))
  setStage('evidence download interruption')
  let handed = 0; const monitor = () => { handed++ }; page.on('download', monitor)
  await page.route('**' + path, async route => { const result = await route.fetch({ maxRetries: 0, maxRedirects: 0 }); require(result.status() === 200); await result.dispose(); await route.abort('failed') }, { times: 1 })
  await page.getByRole('button', { name: 'Download evidence', exact: true }).click(); await expect(page.getByRole('alert')).toContainText('No browser handoff was made')
  require(handed === 0)
  // Revoke membership after metadata loaded, before the actual binary GET.
  await page.route('**' + path, async route => {
    sql(`UPDATE vault.case_membership SET active=false WHERE case_id='${caseId}' AND user_id='${ownerId}';`)
    await route.continue()
  }, { times: 1 })
  try {
    await page.getByRole('button', { name: 'Download evidence', exact: true }).click()
    await expect(page.getByRole('alert')).toContainText('download access is denied')
    require(handed === 0)
  } finally { sql(`UPDATE vault.case_membership SET active=true WHERE case_id='${caseId}' AND user_id='${ownerId}';`) }
  page.off('download', monitor)
  require(sql(`SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='${item.id}' AND outcome='DENIED';`) === '5')
  await expect.poll(counts).toBe('3|3|3|3')
  require(snapshot() === before && ciphertext().equals(originalCiphertext))
  await signOut(); await login(accounts[1])
  return new Set([api, path])
}
