// Synthetic HTTPS acceptance only; credentials arrive through the existing private pipe.
import { execFileSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { expect } from '@playwright/test'

export async function checkCustody({ browser, page, context, accounts, container, storage, caseId, otherCaseId, ownerId, basic, login, signOut, navigate, setStage }) {
  const require = value => { if (!value) throw new Error('Synthetic custody assertion failed') }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/
  require([caseId, otherCaseId, ownerId].every(value => uuid.test(value)) && /^[0-9a-f]{64}$/.test(container) && resolve(storage) === storage)
  const sql = input => execFileSync('docker', ['exec', '--interactive', container, 'psql', '-X', '--set=ON_ERROR_STOP=1', '--username', 'vault_admin', '--dbname', 'evidence_vault', '--tuples-only', '--no-align'], { input, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'], timeout: 10000, windowsHide: true }).trim()
  const base = 'https://127.0.0.1:5173', paths = new Set()
  const tokenFor = async (account, client = context.request) => {
    const response = await client.get(base + '/api/auth/csrf', { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 200); const value = await response.json(); await response.dispose(); require(value.headerName === 'X-CSRF-TOKEN'); return value.token
  }
  const read = async (account, path, expected = 200) => {
    paths.add(path)
    const response = await context.request.get(base + path, { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === expected)
    const value = expected === 200 ? await response.json() : null; await response.dispose(); return value
  }
  const user = async account => {
    const response = await context.request.get(base + '/api/auth/me', { headers: { Authorization: basic(account) }, maxRetries: 0, maxRedirects: 0 })
    require(response.status() === 200); const value = await response.json(); await response.dispose(); require(uuid.test(value.id)); return value.id
  }
  setStage('custody acquisition')
  const analystId = await user(accounts[2]), otherId = await user(accounts[3])
  const bytes = Buffer.from('Synthetic Stage 5 custody fixture.\n'), token = await tokenFor(accounts[1])
  const acquired = await context.request.post(base + `/api/cases/${caseId}/evidence`, { headers: { Authorization: basic(accounts[1]), 'X-CSRF-TOKEN': token, 'Content-Type': 'application/octet-stream', 'X-Evidence-Filename': 'synthetic-custody.bin', 'Idempotency-Key': randomUUID() }, data: bytes, maxRetries: 0, maxRedirects: 0 })
  require(acquired.status() === 201); const item = await acquired.json(); await acquired.dispose(); require(uuid.test(item.id))
  const content = JSON.parse(sql(`SELECT row_to_json(c) FROM vault.evidence_content c WHERE evidence_id='${item.id}';`))
  require(uuid.test(content.storage_id)); const file = join(storage, content.storage_id + '.ev1'), encrypted = readFileSync(file)
  require(!encrypted.includes(bytes))
  const root = `/api/cases/${caseId}/evidence/${item.id}/custody`, route = root.slice(4), requests = root + '/requests'
  paths.add(root); paths.add(requests)
  const recordPath = request => {
    const path = new URL(request.url()).pathname
    if (path === root || new RegExp('^' + requests + '(?:/[0-9a-f-]{36}/(?:accept|reject|cancel|expire))?$').test(path)) paths.add(path)
  }
  page.on('request', recordPath)
  const snapshot = tables => sql(`SELECT jsonb_build_array(${tables.map(table => `(SELECT jsonb_agg(to_jsonb(t) ORDER BY to_jsonb(t)::text) FROM vault.${table} t WHERE ${table === 'evidence' ? 'id' : 'evidence_id'}='${item.id}')`).join(',')})::text;`)
  const originalTables = ['evidence', 'evidence_content', 'evidence_ingestion', 'evidence_event', 'initial_custody']
  const custodyTables = ['custody_state', 'custody_event', 'custody_transfer', 'custody_audit']
  const originals = snapshot(originalTables), readAudits = () => sql(`SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='${item.id}';`)
  require(readAudits() === '0')
  const status = () => page.getByRole('region', { name: 'Custody command status', exact: true })
  const actions = () => page.getByRole('region', { name: 'Custody actions', exact: true })
  const open = async (account, version) => {
    await signOut(); await login(account); await navigate(route)
    await expect(page.getByTestId('custody-version')).toHaveText(String(version))
  }
  const submit = async (operation, reason, recipient) => {
    await page.getByLabel('Action', { exact: true }).selectOption(operation)
    if (recipient) await page.getByLabel('Recipient UUID (required)').fill(recipient)
    await page.getByLabel('Reason (required)', { exact: true }).fill(reason)
    await actions().getByRole('button', { name: new RegExp('^(Request|Accept|Reject|Cancel|Expire) transfer$') }).click()
  }
  const confirmed = async (version, custodian, state) => {
    await expect(status()).toContainText('Recorded transfer outcome: ' + state)
    await expect(page.getByTestId('custody-version')).toHaveText(String(version))
    await expect(page.getByTestId('custodian')).toHaveText(custodian)
  }
  const pendingId = () => sql(`SELECT id FROM vault.custody_transfer WHERE evidence_id='${item.id}' AND state='PENDING';`)
  setStage('custody transitions')
  await open(accounts[1], 0); await submit('request', 'Synthetic analysis request', analystId); await confirmed(1, ownerId, 'PENDING')
  await expect(page.getByText('Backend receipt deadline:', { exact: false })).toBeVisible()
  await open(accounts[2], 1); await expect(page.getByText('Exact deadline unavailable from history.', { exact: false })).toBeVisible()
  await submit('accept', 'Synthetic acceptance'); await confirmed(2, analystId, 'ACCEPTED')
  await submit('request', 'Synthetic return request', ownerId); await confirmed(3, analystId, 'PENDING')
  await open(accounts[1], 3); await submit('reject', 'Synthetic rejection'); await confirmed(4, analystId, 'REJECTED')
  await open(accounts[2], 4); await submit('request', 'Synthetic cancellation request', ownerId); await confirmed(5, analystId, 'PENDING')
  await submit('cancel', 'Synthetic cancellation'); await confirmed(6, analystId, 'CANCELLED')
  await submit('request', 'Synthetic expiry request', ownerId); await confirmed(7, analystId, 'PENDING')
  await open(accounts[3], 7); await submit('expire', 'Synthetic premature expiry')
  await expect(status().getByRole('alert')).toContainText('Custody conflict')
  const expiring = pendingId(); require(uuid.test(expiring))
  // Owned fixture only: no browser timer and no 24-hour sleep.
  sql(`UPDATE vault.custody_transfer SET expires_at=clock_timestamp()-interval '1 second' WHERE id='${expiring}' AND evidence_id='${item.id}';`)
  await page.getByRole('button', { name: 'Refresh custody', exact: true }).click()
  await expect(page.getByTestId('custody-version')).toHaveText('7')
  await submit('expire', 'Synthetic explicit expiry'); await confirmed(8, analystId, 'EXPIRED')
  setStage('custody acknowledgement retries')
  let originalCommand
  await page.route('**' + requests, async interception => {
    originalCommand = interception.request().postDataJSON()
    const response = await interception.fetch({ maxRetries: 0, maxRedirects: 0 }); require(response.status() === 200)
    await response.dispose(); await interception.abort('failed')
  }, { times: 1 })
  await open(accounts[2], 8); await submit('request', 'Synthetic lost request receipt', ownerId)
  await expect(status().getByRole('alert')).toContainText('Outcome uncertain')
  require((await read(accounts[2], root)).version === 9)
  const retry = page.waitForResponse(response => new URL(response.url()).pathname === requests)
  await page.getByRole('button', { name: 'Retry exact attempt', exact: true }).click()
  const retried = await retry; require(retried.status() === 200 && JSON.stringify(retried.request().postDataJSON()) === JSON.stringify(originalCommand))
  await confirmed(9, analystId, 'PENDING')
  const transfer = pendingId(); require(uuid.test(transfer)); const acceptPath = requests + '/' + transfer + '/accept'; paths.add(acceptPath)
  await open(accounts[1], 9)
  await page.route('**' + acceptPath, async interception => {
    originalCommand = interception.request().postDataJSON()
    const response = await interception.fetch({ maxRetries: 0, maxRedirects: 0 }); require(response.status() === 200)
    await response.dispose(); await interception.abort('failed')
  }, { times: 1 })
  await submit('accept', 'Synthetic lost acceptance receipt'); await expect(status().getByRole('alert')).toContainText('Outcome uncertain')
  const retryAccept = page.waitForResponse(response => new URL(response.url()).pathname === acceptPath)
  await page.getByRole('button', { name: 'Retry exact attempt', exact: true }).click()
  const accepted = await retryAccept; require(accepted.status() === 200 && JSON.stringify(accepted.request().postDataJSON()) === JSON.stringify(originalCommand))
  await confirmed(10, ownerId, 'ACCEPTED')
  require(sql(`SELECT count(*) FROM vault.custody_event WHERE transfer_id='${transfer}';`) === '2')
  const post = async (account, path, body, expected, csrf = true, client = context.request) => {
    paths.add(path)
    const token = csrf === true ? await tokenFor(account, client) : csrf
    const response = await client.post(base + path, { headers: { Authorization: basic(account), ...(token ? { 'X-CSRF-TOKEN': token } : {}) }, data: body, maxRetries: 0, maxRedirects: 0 })
    const status = response.status(); await response.dispose()
    if (expected !== undefined) require(status === expected)
    return status
  }
  const command = (version, reason = 'Synthetic denied request') => ({ requestId: randomUUID(), recipientId: analystId, expectedVersion: version, reason })
  setStage('custody authorization')
  // Fixed step ids only: failures name the step, never response data.
  let step = 'custody-authz-00', afterRace
  try {
    for (const [index, account] of [accounts[0], accounts[4], accounts[5]].entries()) {
      step = 'custody-authz-0' + (index + 1); await post(account, requests, command(10), 404)
    }
    step = 'custody-authz-04'; await post(accounts[2], requests, command(10), 404)
    step = 'custody-authz-05'; await post(accounts[1], requests, { ...command(10), recipientId: otherId }, 403, false)
    step = 'custody-authz-06'; await post(accounts[1], requests, command(10), 403, 'synthetic-invalid')
    step = 'custody-authz-07'; await post(accounts[1], `/api/cases/${otherCaseId}/evidence/${item.id}/custody/requests`, command(10), 404)
    step = 'custody-authz-08'; await open(accounts[4], 10); await expect(page.getByLabel('Action', { exact: true })).toHaveCount(0)
    step = 'custody-authz-09'; await open(accounts[1], 10); await submit('request', 'Synthetic competing request', analystId); await confirmed(11, ownerId, 'PENDING')
    step = 'custody-authz-10'; const competing = pendingId(); require(uuid.test(competing))
    step = 'custody-authz-11'; await post(accounts[3], requests + '/' + competing + '/accept', { expectedVersion: 11, reason: 'Wrong recipient' }, 404)
    // Each competing user gets its own cookie jar, session and CSRF token, as two
    // real browsers would; a shared jar let one bootstrap invalidate the other.
    // Same TLS settings as the shared context (ephemeral self-signed test certificate).
    step = 'custody-authz-12'
    const racers = await Promise.all([0, 1].map(() => browser.newContext({ ignoreHTTPSErrors: true })))
    let outcomes
    try {
      outcomes = (await Promise.allSettled([
        post(accounts[2], requests + '/' + competing + '/accept', { expectedVersion: 11, reason: 'Synthetic competing accept' }, undefined, true, racers[0].request),
        post(accounts[1], requests + '/' + competing + '/cancel', { expectedVersion: 11, reason: 'Synthetic competing cancel' }, undefined, true, racers[1].request),
      ])).map(outcome => outcome.status === 'fulfilled' ? outcome.value : 0)
    } finally { await Promise.all(racers.map(racer => racer.close())) }
    // accept,cancel order; 000 means no response (e.g. CSRF bootstrap failed).
    if ([...outcomes].sort().join(',') !== '200,409') console.error('Custody race statuses: ' + outcomes.map(code => String(code).padStart(3, '0')).join(','))
    require([...outcomes].sort().join(',') === '200,409')
    step = 'custody-authz-13'; afterRace = await read(accounts[1], root); require(afterRace.version === 12)
  } catch (error) {
    console.error('Custody assertion failed: custody authorization/' + step)
    throw error
  }
  const currentAccount = afterRace.custodianId === ownerId ? accounts[1] : accounts[2]
  const currentId = afterRace.custodianId, nextId = currentId === ownerId ? analystId : ownerId
  setStage('custody audit rollback')
  await open(currentAccount, 12)
  const beforeFailure = snapshot(custodyTables)
  // Fault injection exists only inside this disposable, owned database, as in Java ITs.
  sql("CREATE FUNCTION vault.stage5_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic audit failure'; END $$; CREATE TRIGGER stage5_fail_audit BEFORE INSERT ON vault.custody_audit FOR EACH ROW EXECUTE FUNCTION vault.stage5_fail_audit();")
  try {
    await submit('request', 'Synthetic audit rollback and retry', nextId)
    await expect(status().getByRole('alert')).toContainText('Outcome uncertain')
    require(snapshot(custodyTables) === beforeFailure)
  } finally { sql('DROP TRIGGER stage5_fail_audit ON vault.custody_audit; DROP FUNCTION vault.stage5_fail_audit();') }
  await page.getByRole('button', { name: 'Retry exact attempt', exact: true }).click(); await confirmed(13, currentId, 'PENDING')
  const auditTransfer = pendingId(); require(uuid.test(auditTransfer))
  const beforeAcceptFailure = snapshot(custodyTables)
  sql("CREATE FUNCTION vault.stage5_fail_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'Synthetic audit failure'; END $$; CREATE TRIGGER stage5_fail_audit BEFORE INSERT ON vault.custody_audit FOR EACH ROW EXECUTE FUNCTION vault.stage5_fail_audit();")
  try {
    await post(currentId === ownerId ? accounts[2] : accounts[1], requests + '/' + auditTransfer + '/accept', { expectedVersion: 13, reason: 'Synthetic audit failed acceptance' }, 503)
    require(snapshot(custodyTables) === beforeAcceptFailure)
  } finally { sql('DROP TRIGGER stage5_fail_audit ON vault.custody_audit; DROP FUNCTION vault.stage5_fail_audit();') }
  await submit('cancel', 'Synthetic audit fixture cancellation'); await confirmed(14, currentId, 'CANCELLED')
  setStage('custody history and originals')
  // Fast long-history fixture uses the actual audited transition function, never
  // fabricated custody rows. All evidence and identities belong to this harness.
  sql(`DO $$ DECLARE t uuid; v bigint; r jsonb; BEGIN FOR i IN 1..50 LOOP
    SELECT version INTO v FROM vault.custody_state WHERE evidence_id='${item.id}'; t=gen_random_uuid();
    r=vault.custody_operation('${caseId}','${item.id}','${currentId}','REQUEST',t,'${nextId}',v,repeat('界',1000),-1);
    IF r->>'status'<>'200' THEN RAISE EXCEPTION 'Synthetic request fixture failed'; END IF;
    r=vault.custody_operation('${caseId}','${item.id}','${currentId}','CANCEL',t,NULL,v+1,'Synthetic fixture cancellation',-1);
    IF r->>'status'<>'200' THEN RAISE EXCEPTION 'Synthetic cancellation fixture failed'; END IF;
  END LOOP; END $$;`)
  const reads = []
  const recordRead = request => { if (new URL(request.url()).pathname === root && request.method() === 'GET') reads.push(new URL(request.url()).search) }
  page.on('request', recordRead)
  setStage('custody history first page')
  await open(currentAccount, 114)
  // Development Strict Mode can start and cancel one initial effect read.
  require(reads.filter(query => query === '').length >= 1 && reads.filter(query => query === '').length <= 2)
  require(reads.filter(query => query === '?after=113').length === 1 && reads.every(query => query === '' || query === '?after=113'))
  await expect(page.getByRole('list', { name: 'Custody events', exact: true }).getByRole('listitem')).toHaveCount(100)
  setStage('custody history pagination')
  await page.getByRole('button', { name: 'Load more custody events', exact: true }).click()
  await expect(page.getByRole('list', { name: 'Custody events', exact: true }).getByRole('listitem')).toHaveCount(115)
  require(reads.filter(query => query === '?after=99').length === 1 && reads.length <= 4)
  require(reads.every(query => ['', '?after=113', '?after=99'].includes(query)))
  page.off('request', recordRead)
  setStage('custody originals')
  const checks = [
    sql(`SELECT count(*),count(DISTINCT sequence),max(sequence) FROM vault.custody_event WHERE evidence_id='${item.id}';`) === '115|115|114',
    sql(`SELECT count(*) FROM vault.custody_audit WHERE evidence_id='${item.id}' AND status=404;`) !== '0',
    sql(`SELECT count(*) FROM vault.custody_audit WHERE evidence_id='${item.id}' AND status=409;`) !== '0',
    readAudits() === '0', snapshot(originalTables) === originals, readFileSync(file).equals(encrypted),
  ]
  if (!checks.every(Boolean)) console.error('Custody invariant flags (events,denial,conflict,byte-audit,original-rows,ciphertext): ' + checks.map(Number).join(''))
  require(checks.every(Boolean))
  page.off('request', recordPath)
  await signOut(); await login(accounts[1]); return paths
}
