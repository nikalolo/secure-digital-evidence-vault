// Synthetic database metadata fixtures only; never upload or read evidence bytes.
import { execFileSync } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { expect } from '@playwright/test'

export async function checkEvidenceDiscovery({ page, context, accounts, container, caseId, otherCaseId, ownerId, basic, login, signOut, navigate, setStage }) {
  const require = condition => { if (!condition) throw new Error('Synthetic metadata acceptance assertion failed') }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  require([caseId, otherCaseId, ownerId].every(value => uuid.test(value)) && /^[0-9a-f]{64}$/.test(container))
  const sql = input => execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1',
    '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], {
    input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], windowsHide: true, timeout: 10_000,
  }).trim()
  const api = `/api/cases/${caseId}/evidence`
  const emptyApi = `/api/cases/${otherCaseId}/evidence`
  const ids = Array.from({ length: 53 }, () => randomUUID()).sort()
  const hidden = [randomUUID(), randomUUID(), randomUUID()]
  const digest = createHash('sha256').update(Buffer.from([1])).digest('hex')
  setStage('evidence fixtures')
  // Match the existing backend metadata integration fixture: publication records
  // obey real transition/event/custody constraints, but require no ciphertext.
  const statements = ['BEGIN;']
  for (const [index, id] of [...ids, ...hidden].entries()) {
    statements.push(`INSERT INTO vault.evidence(id,case_id,submitted_by,original_filename,received_at,byte_count,sha256,request_id) VALUES ('${id}','${caseId}','${ownerId}','Synthetic metadata ${String(index + 1).padStart(3, '0')}.bin','2026-11-14T09:00:00.123456Z',1,'${digest}','${randomUUID()}');`)
    if (id === hidden[2]) continue
    statements.push(`INSERT INTO vault.evidence_ingestion(evidence_id) VALUES ('${id}');`)
    if (id === hidden[0]) continue
    const state = id === hidden[1] ? 'FAILED' : 'READY'
    if (state === 'READY') statements.push(`UPDATE vault.evidence_ingestion SET object_created=true WHERE evidence_id='${id}'; INSERT INTO vault.initial_custody(evidence_id,custodian_id) VALUES ('${id}','${ownerId}');`)
    statements.push(`INSERT INTO vault.evidence_event(id,evidence_id,case_id,actor_id,outcome) VALUES ('${randomUUID()}','${id}','${caseId}','${ownerId}','${state}'); UPDATE vault.evidence_ingestion SET state='${state}' WHERE evidence_id='${id}';`)
  }
  statements.push('COMMIT;'); sql(statements.join('\n'))
  const read = async (account, path, expected) => {
    const response = await context.request.get('https://127.0.0.1:5173' + path, {
      headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0, timeout: 10_000,
    })
    require(response.status() === expected)
    const text = await response.text()
    if (expected === 200) require(response.headers()['cache-control']?.includes('no-store'))
    else require(!/originalFilename|sha256|byteCount/.test(text))
    await response.dispose()
    return expected === 200 ? JSON.parse(text) : null
  }
  // Provisioning is offline; the extra case grant uses the unchanged real policy.
  const auditor = await context.request.get('https://127.0.0.1:5173/api/auth/me', { headers: { Authorization: basic(accounts[4]) }, maxRetries: 0, maxRedirects: 0 })
  require(auditor.status() === 200)
  const auditorId = (await auditor.json()).id; await auditor.dispose(); require(uuid.test(auditorId))
  require(await page.evaluate(async ({ caseId, userId }) => {
    const { grantMembership } = await import('/src/cases/membership.ts')
    return (await grantMembership(caseId, { userId, responsibility: 'AUDITOR' })).active
  }, { caseId, userId: auditorId }))
  const tables = ['evidence_content', 'evidence_ingestion', 'evidence_event', 'initial_custody', 'evidence_read_event', 'custody_state', 'custody_transfer', 'custody_event', 'custody_audit']
  const snapshot = () => sql(`SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.evidence t WHERE case_id='${caseId}'),(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.security_event t WHERE case_id='${caseId}'),${tables.map(table => `(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.${table} t JOIN vault.evidence e ON e.id=t.evidence_id WHERE e.case_id='${caseId}')`).join(',')})::text;`)
  const before = snapshot()
  const validate = item => {
    require(Object.keys(item).sort().join(',') === 'byteCount,id,originalFilename,receivedAt,sha256,status,submittedBy')
    require(ids.includes(item.id) && item.submittedBy === ownerId && item.byteCount === 1 && item.sha256 === digest && item.status === 'READY')
    require(item.receivedAt === '2026-11-14T09:00:00.123456Z' && item.originalFilename.startsWith('Synthetic metadata '))
  }
  setStage('evidence metadata pagination')
  const response = page.waitForResponse(response => new URL(response.url()).pathname === emptyApi)
  await navigate(emptyApi.slice(4)); require((await response).status() === 200)
  await expect(page.getByRole('heading', { name: 'No published evidence' })).toBeVisible()
  const firstResponse = page.waitForResponse(response => new URL(response.url()).pathname === api)
  await navigate(api.slice(4))
  const first = await (await firstResponse).json()
  require(first.items.length === 50 && typeof first.nextCursor === 'string'); first.items.forEach(validate)
  require(first.items.map(item => item.id).join(',') === ids.slice(0, 50).join(','))
  const nextResponse = page.waitForResponse(response => new URL(response.url()).pathname === api && new URL(response.url()).searchParams.has('cursor'))
  await page.getByRole('button', { name: 'Next page', exact: true }).click()
  const next = await nextResponse
  require(new URL(next.url()).searchParams.get('cursor') === first.nextCursor)
  const last = await next.json(); require(last.items.length === 3 && last.nextCursor === null); last.items.forEach(validate)
  require(last.items.map(item => item.id).join(',') === ids.slice(50).join(','))
  await expect(page.getByRole('button', { name: 'Next page', exact: true })).toBeDisabled()
  await page.getByRole('link', { name: last.items[0].originalFilename, exact: true }).click()
  await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).toContainText(digest)
  await expect(page.getByRole('region', { name: 'Evidence acquisition metadata' })).toContainText('A separate integrity observation does not change acquisition metadata')
  validate(await read(accounts[1], `${api}/${ids[0]}`, 200))
  setStage('evidence authorization')
  for (const account of [accounts[2], accounts[3], accounts[4]]) {
    const allowed = await read(account, api, 200); require(allowed.items.length === 50); allowed.items.forEach(validate)
    validate(await read(account, `${api}/${ids[0]}`, 200))
  }
  for (const id of hidden) await read(accounts[1], `${api}/${id}`, 404)
  await read(accounts[1], `${emptyApi}/${ids[0]}`, 404)
  await read(accounts[2], emptyApi, 404)
  await read(accounts[1], `${emptyApi}?cursor=${first.nextCursor}`, 400)
  await read(accounts[0], api, 404); await read(accounts[0], `${api}/${ids[0]}`, 404)
  const anonymous = await context.request.get('https://127.0.0.1:5173' + api, { maxRetries: 0, maxRedirects: 0 })
  require(anonymous.status() === 401 && anonymous.headers()['www-authenticate'] === 'Basic realm="Realm"'); await anonymous.dispose()
  await signOut(); await login(accounts[4]); await navigate(api.slice(4))
  await expect(page.getByRole('link', { name: first.items[0].originalFilename, exact: true })).toBeVisible()
  await signOut(); await login(accounts[0]); await navigate(api.slice(4))
  await expect(page.getByRole('alert')).toContainText('unavailable or you do not have access')
  setStage('evidence audit')
  require(snapshot() === before)
  const audit = sql(`SELECT count(*) FILTER (WHERE outcome='ALLOWED'),count(*) FILTER (WHERE outcome='DENIED'),count(*) FILTER (WHERE outcome='NOT_FOUND'),count(*) FILTER (WHERE outcome='INVALID'),count(*) FILTER (WHERE (outcome<>'ALLOWED' AND returned_count<>0) OR (operation='DETAIL' AND returned_count>1)) FROM vault.evidence_metadata_event WHERE case_id IN ('${caseId}','${otherCaseId}');`).split('|').map(Number)
  require(audit[0] >= 10 && audit[1] >= 3 && audit[2] >= 4 && audit[3] === 1 && audit[4] === 0)
  await signOut(); await login(accounts[1])
  return new Set([api, emptyApi, ...ids.map(id => `${api}/${id}`)])
}
