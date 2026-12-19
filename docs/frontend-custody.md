# Browser chain of custody

The custody page integrates the existing Java/PostgreSQL workflow. Open it from
evidence details or `/cases/{caseId}/evidence/{evidenceId}/custody`. It records
accountable vault responsibility. It does not establish physical possession,
exclusive copies, source authenticity or legal admissibility. Custody never grants
evidence-byte access and this page does not download or verify evidence bytes.

## Contract and authorization

The authoritative implementation is [CustodyController](../src/main/java/io/github/secureevidence/vault/evidence/CustodyController.java),
[CustodyService](../src/main/java/io/github/secureevidence/vault/evidence/CustodyService.java)
and [V6](../src/main/resources/db/migration/V6__custody_transfers.sql).
All paths below are relative to
`/api/cases/{caseId}/evidence/{evidenceId}/custody`; successful responses are 200.

| Method and suffix | Request | Browser behavior |
| --- | --- | --- |
| GET, no suffix | Optional `after` sequence | Current custodian, observed version and up to 100 ascending events |
| POST `/requests` | `requestId`, `recipientId`, `expectedVersion`, `reason` | Request a transfer to a known participant UUID |
| POST `/requests/{requestId}/accept` | `expectedVersion`, `reason` | Named recipient accepts responsibility |
| POST `/requests/{requestId}/reject` | `expectedVersion`, `reason` | Named recipient rejects; custodian remains unchanged |
| POST `/requests/{requestId}/cancel` | `expectedVersion`, `reason` | Requester cancels; custodian remains unchanged |
| POST `/requests/{requestId}/expire` | `expectedVersion`, `reason` | Eligible participant explicitly attempts expiry |

An active INVESTIGATOR needs an active MANAGER or INVESTIGATOR case grant; an
active ANALYST needs an active ANALYST grant. Only the current custodian requests.
The recipient must also be eligible. Acceptance rechecks requester eligibility.
An active AUDITOR with an AUDITOR grant can read history, but cannot mutate.
ADMIN has no bypass. Account deactivation does not erase existing responsibility.
Exceptional reassignment is not implemented.

Controls use the authenticated global role and observed UUIDs as hints; there is
no participant directory or browser-side proof of case eligibility. The backend
reauthorizes every read, command and retry. Permission and unavailable-resource
feedback conceal resource existence. UUIDs are displayed without invented names.

## Bounded history and pending interpretation

History has camelCase `custodianId` and `version`, with snake_case event fields.
Transfer receipts use snake_case, including `expected_version` and `expires_at`.
Strict decoding checks exact keys, UUIDs, nullable fields, actions/states, timestamp
offsets, safe integers, sequence continuity, evidence identity and event semantics.
Malformed, truncated, oversized or inconsistent responses do not authorize controls.

Only the exact custody-history GET has a 512 KiB response mode. Existing sensitive
JSON operations, CSRF and custody mutation receipts retain their 4 KiB bounds.
Node coverage exercises an actual 100-event page with 1,000-character multibyte
reasons above 4 KiB; this is not a global response-limit increase.

Initial loading reads one page. If it does not reach the observed version, one
bounded tail read uses `after=version-1`. Mutations require matching versions and
a validated latest event. A latest `TRANSFER_REQUESTED` identifies pending work;
no unsupported pending-transfer endpoint is used. Changing/inconclusive observations
disable commands and offer Refresh. This requires at most two initial reads, not
every history page. A later concurrent change can still produce a backend conflict.

Load More uses the last displayed sequence. A changed version or invalid page
invalidates the observation for mutations. Pages are live observations, not a
snapshot export. Refresh starts again. There is no polling: each history read
creates a required custody audit observation. Explicitly loaded pages accumulate
in screen memory; very long histories can consume browser memory.

## Expiry and command acknowledgement

The server assigns a 24-hour deadline. Passing it does not automatically resolve
the pending request. Expire is an explicit operation; an early attempt conflicts.
The browser never schedules expiry or computes a deadline from event timestamps.

An exact deadline is shown only from a validated PENDING mutation receipt matching
the observed pending transfer. After a reload/account change/navigation it is
unavailable from history. The backend clock and policy determine eligibility.

All POSTs use explicit Basic authentication, a fresh authenticated CSRF bootstrap
and the matching Secure session cookie. One synchronous screen-wide mutation lock
prevents duplicate and competing submissions. There are no optimistic transitions
or automatic retries. A validated success triggers an authoritative history refresh.

Timeouts, transport loss, malformed success and unavailable acknowledgements are
uncertain: a dispatched operation may have committed. The screen retains the
immutable exact attempt in memory and disables replacement commands. Refresh can
inspect current state; Retry exact attempt explicitly resends the original command
with fresh CSRF. Request retries preserve request UUID, recipient, original version
and exact reason. Resolution retries preserve operation, transfer UUID, the version
observed for that resolution and its separate resolution reason.

The receipt's `expected_version` and `reason` describe the original transfer
request, including on resolution. They are checked as original facts, never reused
as a new current version or resolution reason. A replayed request can return its
existing terminal state. Every retry is reauthorized and may fail after policy or
state changes. Definitive 400/403/404/409 responses require correction/Refresh;
ambiguous failures retain only the exact-attempt retry. Leaving or reloading loses
that retry identity; reconcile history before issuing a new command.

## Isolation, proxy and audit boundaries

Authentication snapshots, case/evidence scope, abort controllers, request identity
and navigation checks discard late headers/bodies, including old-account 401s.
Unmount/account changes cancel reads and writes, but cannot undo a dispatched
backend command. Credentials and attempts are not persisted to browser storage.

The HTTPS proxy permits only exact methods, paths and canonical safe-integer
`after` queries. Unknown queries, encoded variants, trailing slashes and unsupported
operations remain blocked. Host, Origin, CORS and fixed upstream restrictions are
unchanged. Basic challenges are suppressed only on approved POST routes to avoid
native browser credential prompts; backend authentication remains required.

The existing backend serializes per evidence item, checks expected versions and
permits one pending transfer. Transition/history/retry decisions require an audit
record in the same transaction; an audit failure rolls the decision back. Requests
rejected earlier by authentication, CSRF or Java validation need not reach that
audit function. Database/host owners remain privileged, and custody history is not
an independently verified audit chain. See [security assumptions](security-model.md)
and [custody policy](chain-of-custody.md).

## Validation

From `frontend`, run `npm.cmd run typecheck`, `npm.cmd run lint`, `npm.cmd run build`
and `npm.cmd test`. Run `python -B ../scripts/ci/frontend_reports.py` from the same
directory to require every named Node and desktop/mobile test, with no skipped or
retried required results. Report-gate regressions run from the repository root:
`python -B -m unittest discover -s scripts/ci -p test_frontend_reports.py`.

The opt-in [synthetic HTTPS acceptance](frontend.md#isolated-real-backend-acceptance)
includes browser transitions, explicit expiry using an owned database fixture,
competing commands, authorization denials, lost request/resolution acknowledgements,
exact retries, required-audit rollback, long-history pagination and unchanged
original rows/ciphertext. It asserts no evidence-byte read audit for its custody
target. Long history is seeded through the actual audited transition function in
the disposable database. It reuses private credential delivery, sanitized stage
diagnostics and the existing owned-resource cleanup without changing that cleanup.

No Java behavior, migrations, dependencies, deployment workflows, evidence crypto
or storage implementation are changed. Production deployment, identity directory,
automatic expiry, exceptional reassignment and provenance/correction workflows
remain outside this integration. Independent security review remains required.

### Executed evidence (2026-12-16)

All 99 Node tests and 124 desktop/mobile Chrome browser tests passed. Typecheck,
lint and the frontend report gate also passed; their console output was not retained.
All 35 report-gate and 11 demo regressions passed. The Node and browser runs used
the code later committed as `a3f2932`. The later commit changed only acceptance
scripts, their Python regressions and `docs/frontend.md`; `npm test` runs none of
the acceptance scripts.

Real HTTPS/Chrome/Spring Boot/PostgreSQL acceptance exited zero with a freshly
source-built executable: revision `a3f2932cf4d5bd6a8fa53bdb71d69acd483bcee1`,
SHA-256 `5b21ccbf6840dbdfab003fc44605459fbc2c07bf3d9b7623907315ee949b820a`. The
frontend and acceptance files it ran are identical to commit `3b2e561`. The browser
run took 113.8 s in total, 37.9 s of it in custody stages. The native authentication
monitor passed its zero-native-challenge checks and tolerated 4 page-cancelled
interceptions. The
backend log has exactly three ERROR lines, all from deliberate fault injection: one
verification read-audit failure and two custody audit-rollback failures. The owned
container was removed and runtime secrets were not saved. The sanitized
`browser.log` and `backend-provenance.json` are in the ignored, private directory
`tmp/vault-frontend-auth-fko9vcsk/`.

Earlier attempts failed and were corrected without weakening any security control or
changing backend behavior:

- The native authentication monitor treated a request the page cancelled while it
  was paused as a monitor failure. It now tolerates only Chrome's exact
  "Invalid InterceptionId" rejection for continued requests, counts it and still
  fails on any other error (`a3f2932`).
- The competing accept/cancel check received 403 for the accept and 200 for the
  cancel. Both users shared one cookie jar, so the most likely cause is one
  bootstrap invalidating the other's session-backed CSRF token. Each competing user
  now has its own browser context, as two real browsers would (`3b2e561`).
- One run stopped about 183 s after the backend served its first request, consistent
  with the former 180 s
  harness deadline. The deadline is now 300 s with a 360 s outer timeout. Fixed
  step identifiers, race status codes, a deadline marker and per-stage timings are
  whitelisted into `browser.log` (`3b2e561`).

Not rerun for this evidence: the full Java verify suite, production build, npm audit,
secret scanning and hosted CI.
