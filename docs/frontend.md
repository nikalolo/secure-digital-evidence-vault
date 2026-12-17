# Frontend secure evidence workflows

## Current scope

The browser integrates HTTPS authentication, case creation/discovery/details,
additive membership grants, READY evidence metadata, raw upload, verified download,
explicit integrity verification, and chain-of-custody history and transfers.
The [custody guide](frontend-custody.md) describes pagination, backend authorization,
receipt-only deadline visibility and explicit retries after uncertain acknowledgements.
The dashboard has no live statistics.

For current commands, see [runtime and installation](#runtime-and-installation),
[verification commands](#verification-commands), and
[real backend acceptance](#isolated-real-backend-acceptance).
See [download](frontend-download.md), [verification](frontend-verification.md),
and the [documentation reproducibility record](reproducibility.md).

## Historical milestone reports

The stage-specific narratives below describe their original checkpoints.
Statements that later workflows were unavailable apply only to those checkpoints;
the current scope above supersedes them. Dated test counts are historical evidence.

Stage 4C connects explicit evidence download on details. See [download design, contract and limitations](frontend-download.md). Stage 4B and earlier results below are historical records; download is now the sole additional byte endpoint exposed by the UI edge.

Stage 4B adds evidence upload alongside case-scoped metadata listing/details and the
completed case and membership workflows. Authentication retains the private
in-memory client and identity-plus-CSRF bootstrap. Byte retrieval, verification and custody workflows remain unavailable.
Only an explicit upload submission sends the selected file bytes.
Backend code, security configuration, migrations and dependencies are unchanged.

## Stage 4B secure evidence upload

Verified directly against `EvidenceController`, `EvidenceIngestionService`,
`Evidence`, V3's locked ingestion policy, security configuration, application YAML
and real PostgreSQL integration assertions (including publication replay and
concurrent STAGING conflict). No backend, migration or dependency changed.

| Request | Contract |
| --- | --- |
| `POST /api/cases/{caseId}/evidence` | Raw `application/octet-stream` body, not multipart. Required literal `X-Evidence-Filename` and UUID `Idempotency-Key`, explicit Basic, fresh session-bound `X-CSRF-TOKEN` and session cookie. |
| Success | Exactly 201 with `id`, `caseId`, `submittedBy`, `originalFilename`, `receivedAt`, `byteCount`, `sha256`. No status, storage, key or nonce fields. |

The backend accepts any byte format and rejects empty bodies. The default bound is
10,485,760 bytes, configurable from 1 through 16,777,216; concurrency defaults to
2 (configurable 1?8). No limit-discovery endpoint exists. The UI conservatively
limits to 10 MiB and handles 413 for a lower server limit. Backend filename rules
reject blank names, more than 200 Java characters, dot/dot-dot, ISO controls,
slash, backslash and colon. The UI further requires printable ASCII without edge
spaces because the backend accepts a literal header with no Unicode encoding
contract; it never silently changes a name. Rename a local copy if needed.
No MIME allowlist, collection-time field or other provenance input is invented.

Only active INVESTIGATOR users with active MANAGER/INVESTIGATOR case membership
can ingest. ADMIN, ANALYST, AUDITOR and nonmembers have no bypass. Validation is
not an authorization check: the backend remains authoritative and rechecks at
reservation and publication under shared identity/membership locks. Unknown and
inaccessible cases share 404 behavior; 401 clears the client context, 403 covers
CSRF/access denial, 400 invalid metadata/empty body, 413 excessive bytes, 409
idempotency conflict, and 503 resource/storage/crypto/audit/database unavailability.
An unsupported content type may return 415. No raw error body is displayed.

Retry UUIDs are scoped to the submitting user. Same case, exact filename, length
and server-computed SHA-256 with existing READY returns the original acquisition
and 201 without new encryption, custody or success events. A changed payload/case
or STAGING/FAILED attempt returns 409; the UI requests operator reconciliation
rather than promising eventual success. A new UUID intentionally creates a new
acquisition, even for identical bytes. The frontend never automatically retries.
It retains the selected immutable File, authentication snapshot, case and one
cryptographically random UUID in memory for explicit same-attempt retries, with
a fresh CSRF token for every POST. There is no automatic new key on failure.
After confirmed success the user may explicitly start another acquisition.

The existing client sends bytes once using fetch and provides a pending indicator,
not percentage progress. Its 20-second request timeout may yield an uncertain
outcome; backend ingestion can continue after browser abort, route change or
sign-out. The UI warns about this and about losing the retry key on reload,
leaving the page or account change. Old responses cannot update a newer screen
or session. No credential, file, receipt or retry state is written to browser
storage, logs or URLs; no preview, client hash or encryption is performed.
Only exact, matching seven-field 201 receipts are rendered. The recorded digest
and acknowledgement describe ingestion, not independent integrity verification.

Backend processing bounds plaintext in memory, computes SHA-256, reserves unique
per-key nonces, writes external-key AES-256-GCM with authenticated acquisition
metadata, reads/authenticates the persisted representation, and atomically commits
READY, initial custody and the required success audit. Plaintext buffers are
cleared, originals remain immutable, and failed/STAGING recovery follows the
existing backend rules. These are backend controls, not client-side guarantees
against a compromised host or database owner.

Only exact `POST /api/cases/{UUID}/evidence` was added to the UI proxy. Queries,
trailing slashes and unsupported methods remain denied. Explicit Basic upload
401s use the same narrowly scoped WWW-Authenticate suppression as existing
cookie-bearing case commands; the denial remains intact. Metadata read challenges
and upstream challenges remain unchanged. Host, Origin, HTTP/2 authority, HTTPS,
CORS and fixed loopback target restrictions are preserved. Production hosting
needs equivalent reviewed handling.

Stage 4B verification (2026-11-15): typecheck, lint and production build passed;
all 61 Node tests passed; focused upload browser tests passed 12/12; the complete
88 desktop/mobile browser suite and actual identity gate passed. All 87 Python CI
regressions passed, including 29 frontend report-gate regressions. The final full browser run after UI-label/reset, receipt validation and
distinct-account UUID fixture refinements passed 88/88. Focused upload browser
executions also passed 12/12. A focused run cleared the complete JSON report
directory; the fail-closed gate detected the missing report, and the complete
suite was run again to regenerate the full report before the final gate. Gates enforce the new identities, no skipped/missing/duplicated
tests and no Playwright retries. Existing Ubuntu CI automatically runs the added
Node/browser tests and Python gates; hosted execution is not claimed here.

The extended real HTTPS/unmodified Spring Boot/disposable PostgreSQL acceptance
passed. It deliberately discarded a real 201, then explicitly replayed the same
File/key and got the original acquisition: one new evidence row, STAGING/READY
success events and one initial custody row. It independently compared the known
synthetic SHA-256, encrypted EV01 format and size, and absence of plaintext in the
persisted representation. No encryption keys or nonce fields were queried or logged. Backend code
performs authenticated readback before acknowledging publication. The harness
also checked 409 for changed bytes, 400 empty bytes, 413 oversized bytes, 403
missing CSRF, four policy denial audits across roles/cases, and proxy-versus-
upstream Basic 401 behavior. It invoked no download/verification/custody endpoint.
An initial acceptance preflight could not connect to stopped Docker Desktop;
starting the engine resolved that prerequisite. The successful run confirmed
owned process/container cleanup and free ports. Private synthetic diagnostics
and ciphertext may remain under ignored `tmp/`; runtime secrets were not saved.

Limitations: no accurate percentage progress, Unicode filename transport,
server-limit discovery, durable retry recovery, operator reconciliation UI,
independent source authenticity/verification, download or custody UI. Backend
STAGING/FAILED conflicts cannot be resolved by this form. Files stay locked after
an attempt so retry cannot change payload; to abandon an uncertain attempt and
select a different file, leave deliberately after reading the warning. Confirmed
success offers a fresh explicit acquisition. Backend single-instance recovery,
external-key/backup and Windows durability limitations still apply. Other browser
engines and manual assistive-technology review remain unverified. No full Java
suite or hosted CI rerun is claimed; live acceptance used the existing executable
of the unchanged backend.

Stage 4B changed-file inventory (23 files):

- Runtime: `frontend/config/proxy-policy.ts`, `frontend/src/app/App.tsx`,
  `frontend/src/app/routes.ts`, `frontend/src/auth/client.ts`,
  `frontend/src/cases/Cases.tsx`, `frontend/src/evidence/EvidenceDiscovery.tsx`,
  `frontend/src/evidence/UploadEvidence.tsx`, `frontend/src/evidence/upload.ts`,
  `frontend/src/features/Page.tsx`, `frontend/src/styles.css`.
- Tests/harness: `frontend/tests/upload.test.ts`, `frontend/tests/proxy.test.ts`,
  `frontend/tests/browser/upload.spec.ts`, `frontend/tests/browser/evidence.spec.ts`,
  `frontend/tests/browser/foundation.spec.ts`,
  `frontend/tests/integration/authentication.mjs`, `frontend/tests/integration/upload.mjs`,
  `scripts/demo/frontend_auth.py`, `scripts/ci/frontend_reports.py`,
  `scripts/ci/test_frontend_reports.py`.
- Documentation: `docs/frontend.md`, `docs/security-model.md`, `docs/demo.md`.
  The existing `PLANS.md` remains ignored and unstaged.

Earlier Stage 4A and case-milestone results below are historical records.

## Stage 4A evidence discovery

Source contracts were checked against `EvidenceMetadataController`,
`EvidenceMetadataService`, V8's locked authorization helper, the HTTP security
configuration and PostgreSQL integration assertions, rather than inferred from
preview routes. See [backend metadata semantics](evidence-metadata-discovery.md).

| Endpoint | Verified contract |
| --- | --- |
| `GET /api/cases/{caseId}/evidence` | 200 `{items, nextCursor}`; optional `limit` defaults to 50, accepts 1–100; optional `cursor`. |
| `GET /api/cases/{caseId}/evidence/{evidenceId}` | 200 metadata for a READY record bound to both identifiers. No query parameters are used. |

Each record has exactly `id`, `originalFilename`, `receivedAt`, `submittedBy`,
`byteCount`, `sha256`, `status`. The UI validates complete UUIDs, bounded nonempty
filename text, valid UTC timestamps with PostgreSQL microsecond precision,
positive safe-integer byte counts, lowercase 64-character SHA-256 and READY.
Unexpected/private properties, missing fields, duplicate IDs, over-sized pages,
malformed/nonprogressing cursors and unexpected successful HTTP statuses fail
closed. Integers beyond JavaScript's exact safe range are rejected. Filenames
are untrusted React text, never interpreted as markup, URLs or filesystem paths.
No storage identifier/path, key, nonce, account detail or evidence bytes are shown.

The backend requires an active role-compatible membership in the requested case:
INVESTIGATOR with MANAGER/INVESTIGATOR responsibility, ANALYST with ANALYST, or
AUDITOR with AUDITOR. ADMIN has no automatic access, even with an old MANAGER
row. Global roles do not grant frontend permissions. Every page and detail read
rechecks server authorization and requires the backend's metadata audit commit.

Missing/nonmember cases, incompatible roles, unknown/cross-case evidence and
STAGING/FAILED/unpublished records share concealed 404 behavior. The UI does not
distinguish existence from access. A defensive 403 produces fixed denied feedback;
401 clears authentication; 400 offers a fresh first-page scan; 5xx, transport and
invalid-response failures show bounded messages without response diagnostics.
Only explicit retry/start-over requests another read. Each read can append a new
metadata audit observation; development StrictMode can replay mount reads.

`evidence/api.ts` uses the existing explicit Basic client with no-store,
same-origin mode, redirect rejection and browser-managed credentials omitted.
Metadata GETs need no CSRF token/session cookie and do not suppress Basic
challenges. The existing fresh-CSRF/session handling for case commands is intact.
Host, Origin, HTTP/2 authority, TLS and CORS settings are unchanged.

`EvidenceDiscovery.tsx` scopes state and pending responses to authentication
snapshot, case, evidence ID and current cursor. Effect cleanup prevents old
navigation/page responses from updating a newer screen; the authentication
generation guard also rejects late headers/bodies/401s after account changes or
local sign-out. No records, credentials or cursor state are persisted.

Lists request 50 records at a time and reuse the server's opaque nextCursor
unchanged. Tokens are never decoded or used as authorization; local wrappers bind
them to their originating case. Previous requests the prior position again;
Start over requests the first page. Detail navigation/return starts a fresh list,
and case/session changes discard continuation history. The UI shows a navigation
page number and returned count, with no fabricated total or completeness claim.
Ordering is ascending acquisition time then evidence UUID. Pages are live views:
concurrent publication behind a used cursor requires restarting to discover it.
There is no cross-request snapshot or forensic export guarantee.

Only the two exact metadata GET paths were added to the proxy. List queries must
use canonical `limit=1..100`, `cursor=<1..200 URL-safe unpadded characters>`, or
`limit=...&cursor=...`. Leading-zero limits, unknown/duplicate parameters, alternate
ordering, encoded/path variants, detail queries and unsupported methods are
rejected locally. This is a deliberately narrow subset of backend query ordering.
Upload, download, verification and custody endpoints remain denied at this edge.

The case-details link, metadata cards, detail fields, live loading/error/page
announcements and native pagination controls follow the existing UI patterns.
READY is labelled as publication only, and the digest as an acquisition baseline;
neither is presented as a successful integrity observation. There are no file
inputs, previews or byte-action controls.

Verification on Windows/Chrome: typecheck, lint and production build passed;
53 Node tests, 76 desktop/mobile browser executions and 27 Python report-gate
regressions passed. The actual report gate passed with every expected identity
and zero skips. An initial browser run exposed StrictMode mount-read replay in
test counts; assertions now distinguish mount reads from exact cursor progression
without changing application security or disabling StrictMode.

The extended isolated HTTPS/unmodified Spring Boot/PostgreSQL acceptance also
passed. It used 53 READY plus three hidden database-only synthetic fixtures, no
files or ciphertext, and verified default 50+3 pages with timestamp ties, exact
seven-field details, an empty case, hidden-state and cross-case 404s, rejection of
a cursor from another case, all compatible responsibilities including AUDITOR,
ADMIN denial and the unchanged unauthenticated Basic challenge. Metadata audit
outcomes/count constraints were checked. Acquisition, security, ingestion,
byte-read and custody snapshots stayed unchanged by metadata GETs. Its existing
Windows Job Object/browser cleanup and exact labelled-container cleanup completed.
Mocked tests cover delayed metadata bodies/account races; live delayed-response
coverage remains the existing case-read test. The full Java suite was not rerun.

The final patch/unignored-new-file secret scan and whitespace checks passed.
No backend, migration, package/lockfile or workflow changed. Hosted CI is not
executed or claimed in this uncommitted task. No staging, commit, push or PR.
Other browsers and manual assistive-technology review remain unverified. Production
HTTPS hosting/challenge handling and metadata/audit retention remain deployment
requirements. No upload, byte access, verification or custody workflow was added.

Stage 4A changed-file inventory:

- Runtime: `frontend/src/evidence/api.ts`, `EvidenceDiscovery.tsx`,
  `frontend/src/app/routes.ts`, `frontend/src/cases/Cases.tsx`,
  `frontend/src/features/Page.tsx`, `frontend/src/styles.css`,
  `frontend/config/proxy-policy.ts`.
- Tests: `frontend/tests/evidence-api.test.ts`, `tests/browser/evidence.spec.ts`,
  `auth-fixture.ts`, `foundation.spec.ts`, and `frontend/tests/proxy.test.ts`.
- Harness/gates: `frontend/tests/integration/evidence.mjs`, `authentication.mjs`,
  `scripts/demo/frontend_auth.py`, `scripts/ci/frontend_reports.py`,
  `scripts/ci/test_frontend_reports.py`.
- Documentation: `docs/frontend.md`, `docs/security-model.md`, `docs/demo.md`;
  the existing ignored `PLANS.md` records local status.

## Case contracts and architecture

Verified against `CaseController`, `InvestigationCase`, `CaseService`,
`IdentityService`, `SecurityConfiguration` and the existing authorization tests in
`CaseAccessIT` and `AuthenticationIT`:

| Endpoint | Response and limits |
| --- | --- |
| `GET /api/cases` | JSON array of case records, ordered by `created_at`, then `id`, capped at 100. No page, cursor, offset, total count or continuation contract. |
| `GET /api/cases/{UUID}` | One case record; may be opened directly even when absent from the capped list. |

Both return the public fields `id`, `title`, `description`,
`responsibleInvestigator`, `createdBy`, `createdAt`. User references are UUIDs,
not names; no roster/directory endpoint is assumed. Times display in UTC.
The UI preserves server ordering, explains the cap and warns when 100 records
are returned; it cannot assert completeness or offer pagination.

Access requires an active identity and active role-compatible membership:
INVESTIGATOR with MANAGER/INVESTIGATOR responsibility, or matching ANALYST/AUDITOR
responsibility. ADMIN has no bypass. Discovery returns only authorized cases,
including an empty array. Detail returns the same 404 for a missing case and an
inaccessible case. Invalid/missing/disabled credentials produce 401. Generic 403
denials are handled without guessing membership or displaying response bodies.

`src/cases/api.ts` validates and copies only those six public fields, checks UUIDs,
timestamps, list shape, duplicate IDs, the 100-result bound and detail ID matching.
It makes exact GET requests through `authentication.request`, retaining private
Basic headers, same-origin mode, no-store, no-referrer and redirect denial.
Case/identity reads omit browser-managed credentials; CSRF bootstrap and unsafe
requests retain the session cookie.
Malformed route IDs make no request. Server and network failures use fixed safe
messages; 404 remains deliberately ambiguous. Retry is explicit and sends fresh
authorized reads; there is no automatic failure retry.

`src/cases/Cases.tsx` owns component-local data and tags every result with the
authentication snapshot and route. It checks that context before publishing or
rendering; unmounted requests are ignored. A fresh login to the same user gets a
different snapshot. Sign-out still clears private authentication, aborts pending
requests and rejects late headers/bodies through the existing generation checks.
No shared case cache, browser storage, logging or sensitive persistent state is
introduced. Every list/detail entry rechecks server authorization; an already
displayed record is a point-in-time response, not a live authorization monitor.
Development React Strict Mode replays mount reads; this is not a network retry.

Synthetic Node and desktop/mobile browser tests cover list/detail success, empty
and capped lists, all denial states, malformed payloads/IDs, server/network
failures, explicit retry, delayed navigation, sign-out and account-switch races,
late 401 and response bodies, storage absence, keyboard navigation, long content
layout and axe WCAG checks. These case suites mock API responses. The opt-in
real-backend case acceptance below is separate; the boundary suite also sends
real TLS HTTP/2 requests to the synthetic Vite server.

The isolated Chrome run demonstrated that a cookie-bearing Fetch POST can enter
native HTTP authentication on a real 401. Fetch cannot independently retain the
HttpOnly CSRF cookie and omit browser-managed HTTP authentication. The development
proxy therefore removes only `WWW-Authenticate` on 401 responses to explicit Basic
`GET /api/auth/csrf`, `POST /api/cases` and exact
`POST /api/cases/{UUID}/memberships`. It preserves status, body, cookies and
all server authorization checks. Case/identity read challenges, other statuses,
missing/non-Basic headers, paths and methods remain unchanged. This is a trusted
UI-edge behavior, not a backend policy change. Production HTTPS hosting must
implement the same narrow rule or supply a separately reviewed authentication
design before this client is deployed. Chromium's
[request conversion](https://chromium.googlesource.com/chromium/src/+/8edb5afb42de91d804c1eda8648f37b81337cb51/third_party/blink/renderer/platform/loader/fetch/url_loader/request_conversion.cc)
shows credential mode passed to network handling; its explicit no-prompt flag is
limited to particular request types/URL credentials, which this client does not use.

## Milestone 3B-2 membership grants

Verified against `CaseController.AssignMember`, `CaseMembership`, `CaseService`,
the V7 authorization helper, `SecurityConfiguration` and membership authorization,
duplicate, audit rollback and concurrency tests in `CaseAccessIT` and
`MembershipConcurrencyIT`.
The backend and migrations are unchanged.

| Contract | Behavior |
| --- | --- |
| `POST /api/cases/{UUID}/memberships` | JSON `userId` (UUID) and `responsibility`; both required. |
| Responsibilities | `MANAGER`, `INVESTIGATOR`, `ANALYST`, `AUDITOR`, with exact enum casing. |
| Grantor | Active INVESTIGATOR with active MANAGER membership in this specific case. ADMIN has no bypass. |
| Target | Active identity with matching global role; MANAGER requires INVESTIGATOR. No directory or username lookup API is assumed. |
| Success | 201 JSON: `caseId`, `userId`, `responsibility`, `active`, `assignedBy`, `assignedAt`. No Location header is promised. |
| 400 | Invalid/missing fields, unknown enum/UUID, nonexistent or inactive target, or incompatible target global role after grantor authorization. |
| 401 | Missing, invalid or disabled Basic identity; CSRF filters can reject an unsafe unauthenticated request first. |
| 403 | Missing/invalid CSRF or insufficient grant authority. A nonexistent case also lacks the required manager membership and returns 403 for a syntactically valid grant. |
| 409 | A target membership row already exists, including an inactive row, after eligibility checks. This operation cannot update or reactivate it. |
| 404 | Handled defensively for unavailable routes/resources; not the service's missing-case grant contract. |

Successful grants and `MEMBERSHIP_ASSIGNED` audit commit in the same transaction.
Policy denials record `MEMBERSHIP_DENIED` independently after rollback. Validation,
CSRF, authentication and duplicate rejection do not produce these service audit
events. Audit failure rolls back a grant; denial-audit failure preserves denial.
These runtime append-only events are not independent tamper evidence against a
privileged database operator. The frontend does not invent an audit-query API.

`GrantMembership.tsx` appears after authorized case details, including on the
existing `/cases/:caseId/membership` route. It warns that the action grants access
to potentially sensitive evidence, uses a known UUID and the four backend roles,
focuses associated field errors, and requires explicit submission. Pending CSRF
and POST work share a synchronous duplicate-submission guard. Global role only
controls presentation: the case read contract exposes no caller responsibility,
so the server remains authoritative for INVESTIGATOR users who are not managers.

`membership.ts` sends only the two supported fields through the unchanged private
authentication client. Each grant obtains fresh session-bound CSRF, sends explicit
Basic and the Secure/HttpOnly/SameSite=Strict session cookie, and requires a matching
201 payload with active status, actor identity and timestamp before success.
400/403/404/409 use fixed grant-specific feedback; 401 clears authentication.
5xx, network loss, unexpected status and malformed success warn that access may
already have been granted. There is no automatic retry or invented membership
list. An authorized manager must check uncertain outcomes through an appropriate
operational process before another submission.

Snapshot, request generation and unmount guards reject late headers, bodies,
errors and successes after sign-out, account switching or navigation. A fresh
login to the same identity also creates a different context. No credentials,
tokens, membership records or sensitive case data are persisted. Sign-out cannot
undo an already accepted grant. Frontend grant management does not add user search,
membership listing, revocation, editing, evidence or custody features.

Verified on Windows/Chrome, 2026-11-14: typecheck, lint, production build, all
45 Node tests and all 60 desktop/mobile browser tests passed with zero failures
or skips. All 83 Python CI regressions and the actual frontend report gate passed.
npm audit found zero vulnerabilities; `git diff --check` passed. Node/browser
identities are required exactly once by the updated gate, including every new
membership identity; regression fixtures reject missing/skipped membership tests.
The browser suite also checks the dedicated membership route and sends real
requests rejecting unsupported membership methods and path variants at the proxy.

The separate real HTTPS/unmodified Spring Boot/disposable PostgreSQL acceptance
passed on the resumed run. It confirmed the exact grant request and six-field 201,
duplicate 409, real CSRF failures, invalid targets/roles, ADMIN/nonmember/analyst/
nonmanager denials, and new-member case access limited to the granted case.
Database inspection confirmed exactly two assigned events, four policy-denial
events and three active memberships including the initial manager, with the
expected actor and targets. Real cookie-bearing grant 401 redirected to login;
the upstream Basic challenge remained intact and the native-auth monitor observed
zero events. Secure/HttpOnly/Strict cookies, renewal and account isolation passed.
Mocked Node/browser membership races test late POST headers/bodies, unmount,
sign-out/account switching and ambiguous outcomes; the live delayed-response
isolation test remains a real case read. This distinction is intentional.

Recovery preserved the interrupted implementation and its tests. The six previous
test PIDs were absent and both ports were free; no recovery termination was needed.
The interrupted restricted browser run's CSRF mock-removal failure was corrected
before resumption. The final host-user run exited normally. The real acceptance
harness confirmed owned-process cleanup and removal of its own database container.
Independent final inspection found no old PIDs, repository test/app processes,
port listeners or harness-labelled containers; exclusive binds to 5173/8080 passed.
Ignored private synthetic diagnostics may remain under `tmp/`; no pre-existing
user data or unrelated process/container was modified. Backend source, migrations,
dependency graph and workflows are unchanged. Existing Java authorization tests
were inspected; the full Maven suite was not rerun for this frontend milestone.

Changed files for 3B-2:

- Runtime: `frontend/src/cases/GrantMembership.tsx`, `membership.ts`, `Cases.tsx`,
  `frontend/src/app/routes.ts`, `frontend/src/features/Page.tsx`,
  `frontend/src/styles.css`, `frontend/config/proxy-policy.ts`.
- Tests: `frontend/tests/membership.test.ts`, `frontend/tests/proxy.test.ts`,
  `frontend/tests/browser/membership.spec.ts`, `foundation.spec.ts`,
  `frontend/tests/integration/authentication.mjs`.
- Harness/gates: `scripts/demo/frontend_auth.py`, `scripts/ci/frontend_reports.py`,
  `scripts/ci/test_frontend_reports.py`.
- Documentation: this guide, `docs/security-model.md`, `docs/demo.md`, and the
  existing ignored local `PLANS.md`.

Remaining limitations: production HTTPS hosting needs the same reviewed narrow
challenge handling or a replacement authentication design; the development proxy
is not production hosting. No roster, directory, edit, reactivation or revocation
API is introduced. Unknown mutation outcomes need operational verification. Other
browsers, assistive-technology review and hosted Linux execution remain unverified
for this milestone. No commit or push.

## Milestone 3B-1 creation behavior (prior milestone)

`POST /api/cases` accepts exactly the form fields `title` and `description`.
Title is required and nonblank, at most 200 Java UTF-16 code units; description
is required in JSON but may be empty, at most 4,000 code units. Both forbid NUL.
The form uses the backend's Java whitespace semantics rather than adding title
patterns, uniqueness rules, required descriptions or other business constraints.
The service strips title boundary whitespace and preserves description text.
Only an active INVESTIGATOR may create. ADMIN, ANALYST and AUDITOR do not qualify.
The creator becomes both `responsibleInvestigator` and `createdBy` and receives
the initial MANAGER membership. Case, membership and CASE_CREATED audit commit
transactionally. Success is 201 with Location `/api/cases/{id}` and the same six
public fields as reads. 409 is handled defensively; case-title uniqueness is not
a backend rule (the existing membership grant's duplicate 409 is unrelated).

`src/cases/CreateCase.tsx` validates fields with associated labels/errors,
focuses the first invalid input, announces pending/failure states, prevents
repeated submit synchronously and disables the button while pending. It treats
all input as text and supports long content and narrow screens. Only a validated
201 response permits navigation to the returned UUID's details, where success
is announced. Discovery is fetched again on re-entry; its existing oldest-first
100-case cap still applies, so a new record may be beyond that cap.

The component checks its original authentication snapshot and mounted lifetime
before publishing a response or navigating. Sign-out/account switching aborts
client requests; late headers/bodies cannot revive an older account. Form data,
credentials and CSRF tokens are not persisted. A sign-out cannot roll back a
request that the backend already accepted. Network loss, 5xx, malformed JSON,
invalid response fields or unexpected success status leave the POST outcome
uncertain; the UI directs users to check discovery before any manual resubmission.
There is no backend idempotency key or reconciliation lookup, so discovery's cap
and lack of search limit recovery from an unknown outcome.

New source/tests: `src/cases/CreateCase.tsx`, `tests/create-case.test.ts`,
`tests/browser/create-case.spec.ts`. Existing authentication/API/pages/styles,
exact proxy policy and boundary tests are extended. The Node and both browser
project identity gates require every creation test; Python regressions reject
each missing/skipped creation identity. Existing cleanup ownership controls remain.

Final Milestone 3B-1 verification on Windows/Chrome (2026-11-13): typecheck,
lint, production build, all 37 Node tests, all 48 mocked desktop/mobile browser
tests, all 82 Python CI regressions and the gate against the actual final reports
passed with zero failures/skips. npm audit reported zero vulnerabilities.
Whitespace checks passed. Existing Java authorization tests were inspected;
the full Maven suite was not rerun because no backend code changed.

The separate real HTTPS/unmodified Spring Boot/disposable PostgreSQL acceptance
passed creation from the form, exact request/201/Location/six-field response,
initial creator ownership, case discovery/details, field validation, missing and
invalid CSRF, ADMIN denial, renewed Secure/HttpOnly/Strict cookies and account
isolation. Real 401 checks passed for reads, the cookie-bearing POST and CSRF
bootstrap, with zero native-auth events; one challenged POST was sent, and failed
CSRF authentication sent none. The upstream POST Basic challenge stayed intact.
Synthetic unit/browser tests cover late POST successes/failures/bodies and
sign-out/account switching; the live held-response isolation check remains a read.

Five earlier live attempts failed: three validation checks that reused CSRF
state across POSTs, one timeout caused by overlapping route/CDP interception,
and the cookie-bearing POST native-auth gate. Negative checks now acquire fresh
tokens through real browser fetches; the challenge barrier uses one CDP session.
The narrow UI-edge header filter resolved the observed native-auth issue.
Each failed and successful run confirmed owned-tree termination and removal of
its own temporary container/database. The initial restricted mocked run stalled
at Windows teardown after passing all assertions; only its verified process tree
was terminated. A host-user run exposed the ambiguous status locator corrected
in both creation suites; the final host-user suite exited successfully.
Ignored private synthetic diagnostics and temporary test TLS artifacts may remain
under `tmp/`; no pre-existing user data/container was changed or removed.

Changed files for this milestone:

- Runtime: `frontend/src/cases/CreateCase.tsx`, `frontend/src/cases/api.ts`,
  `frontend/src/cases/Cases.tsx`, `frontend/src/auth/client.ts`,
  `frontend/src/app/App.tsx`, `frontend/src/app/routes.ts`,
  `frontend/src/features/Page.tsx`, `frontend/src/styles.css`.
- Proxy: `frontend/config/proxy-policy.ts`, `frontend/vite.config.ts`.
- Tests: `frontend/tests/create-case.test.ts`, `frontend/tests/proxy.test.ts`,
  `frontend/tests/browser/create-case.spec.ts`,
  `frontend/tests/browser/foundation.spec.ts`,
  `frontend/tests/integration/authentication.mjs`.
- Harness/gates: `scripts/demo/frontend_auth.py`, `scripts/ci/frontend_reports.py`,
  `scripts/ci/test_frontend_reports.py`.
- Documentation: `docs/frontend.md`, `docs/security-model.md`, `docs/demo.md`,
  plus the existing ignored local `PLANS.md`.

Remaining: production HTTPS/edge deployment, other browser/assistive-technology
and hosted Linux execution, backend pagination and recovery from unknown POST
outcomes beyond the capped discovery list. Membership, evidence and custody UI
workflows stay deferred. No commit or push.

## Runtime and installation

Use Node **24.22.0** and npm **11.19.1** (the pinned CI baseline).
The project accepts Node 24.22 or later within major 24 and enforces this through
`engine-strict`. The lockfile records the exact resolved dependency graph.

From the repository root in Windows PowerShell:

```powershell
node --version
npm.cmd --version
Set-Location frontend
npm.cmd ci --cache ../tmp/npm-cache
$env:VAULT_DEV_TLS_CERT = Read-Host 'Absolute path to the trusted local certificate'
$env:VAULT_DEV_TLS_KEY = Read-Host 'Absolute path to its private key'
npm.cmd run dev
```

Use `npm.cmd` because PowerShell execution policy may block the `npm.ps1` shim;
no execution-policy change is needed. On other shells use `npm` in place of
`npm.cmd`, after changing into `frontend/`.

Obtain a development certificate trusted by your browser with IP SAN `127.0.0.1`;
the supplied paths must identify files outside this repository and outside
Vite's filesystem allowlist. Trust setup is an operator action. No certificate,
private key or CA is shipped or installed by this application. Set both paths or
neither; incomplete configuration fails startup. These are server-only variables,
not `VITE_*` variables. Build does not require a certificate.

Open **`https://127.0.0.1:5173/`** with the real backend bound to
**`http://127.0.0.1:8080`** on the same host. The loopback hop is development-only;
the browser uses HTTPS and receives the backend's Secure cookie unchanged. Keep
`SESSION_COOKIE_SECURE=true` (the default). Do not use a certificate-warning bypass
for interactive credential entry. Without certificates, the HTTP shell can be
viewed but credential fields and sign-in are disabled. Stop the server with Ctrl+C.
Port conflicts fail instead of selecting another port. Do not expose either server
to a network or pass `--host 0.0.0.0`.

## Verification commands

From `frontend/`:

```powershell
npm.cmd run typecheck
npm.cmd run build
npm.cmd run lint
npm.cmd test
npm.cmd audit --cache ../tmp/npm-cache
python ../scripts/ci/frontend_reports.py
npm.cmd run preview
```

Preview serves the production build at **`http://127.0.0.1:4173/`**; it has no API
proxy and sign-in is disabled over HTTP. Stop it with Ctrl+C. `npm test` runs Node
authentication-client/proxy tests followed by Playwright checks against a local
HTTPS server it starts and stops itself. Leave port 5173 free before testing.
The test harness requires OpenSSL (Git for Windows' bundled executable or `openssl`
on PATH). It generates a one-day self-signed test certificate under ignored `tmp/`.
Only the isolated automated test contexts ignore its trust error; interactive
development has no TLS-validation bypass. Tests use the **Google Chrome** channel; Chrome
must be installed. CI instead installs version-matched Chromium and its Ubuntu
dependencies using Playwright, and selects it when `CI` is set. No browser binary
is downloaded by the local commands above. Ignored XML/JSON reports support a
fail-closed CI check requiring each of sixty-two named browser tests in both desktop and
mobile projects, with one passing execution per combination, plus all 94 named
Node test file/name identities exactly once. Missing, duplicate, unrelated,
incomplete, skipped or failed Node results are rejected. The gate checks the
actual Node 24 JUnit structure, normalizing Windows and Ubuntu file separators.
Tests marked `test.only` are forbidden locally and in CI. A filtered run cannot
satisfy the complete report gate. Missing, duplicate, skipped, failed or incomplete
results are rejected; raw reports are not uploaded. Browser
checks run at 1440x1000 and 390x844, cover every route with axe WCAG A/AA checks,
direct entry/reload, breadcrumbs, history, keyboard focus, mobile dialog behavior,
authentication/CSRF bootstrap, safe failures, local sign-out, absence of credential
persistence, and denied proxy methods/paths/hosts/origins. API responses in `npm test`
are mocked; this does not prove a real Spring Boot integration. Automated
accessibility checks do not replace a full assistive-technology review.

Screenshots, video, and Playwright traces are disabled. Generated `node_modules/`,
`dist/`, reports, and temporary npm cache are ignored. Do not commit them.

## Routes

| Route | Behavior |
| --- | --- |
| `/login` | Accessible real login; redirects to dashboard when authenticated |
| `/` | Dashboard; informational workflow, no live statistics |
| `/cases` | Connected read-only case discovery, capped at 100 |
| `/cases/new` | Connected case creation for INVESTIGATOR identities |
| `/cases/:caseId` | Server-authorized case details and additive membership grant form |
| `/cases/:caseId/membership` | Connected grant form within authorized case context |
| `/cases/:caseId/evidence` | Connected case-scoped metadata listing with opaque cursor navigation |
| `/cases/:caseId/evidence/upload` | Connected case-scoped raw upload with explicit same-key retry |
| `/cases/:caseId/evidence/:evidenceId` | Connected acquisition metadata, explicit download and verification; no inline preview |
| `/cases/:caseId/evidence/:evidenceId/custody` | Connected custody history and explicit transfer operations |
| `/security` | Static security information and limitations |
| Any unmatched route | Not-found page |

All routes other than `/login`, including unknown routes, require an authenticated
in-memory context. Direct entry redirects to `/login` using replace navigation;
successful sign-in goes to `/`. An authenticated context is established only after
both identity and CSRF bootstrap succeed. Refresh requires credentials again and
makes no automatic authentication request, even when a session cookie exists.
Contextual routes can be navigated with identifiers in the address. Rendering
a route proves neither resource existence nor authorization. No example resource
identifiers are presented as real records. Future hosting must provide SPA fallback
for frontend routes while keeping API errors out of that fallback. The existing
Spring security configuration does not serve the SPA.

## Structure and design

`src/app/` owns route definitions, shell, navigation, and mobile dialog.
`src/auth/client.ts` owns a private Basic header, immutable identity snapshot,
request cancellation, safe errors and fresh-CSRF request infrastructure.
`src/auth/Login.tsx` collects credentials in uncontrolled form fields, clears the
password immediately on submission (including failures), and never places it in
React state. Errors have an alert role and receive keyboard focus.
`src/features/Page.tsx` holds page framing and previews and delegates connected
case screens to `src/cases/` and evidence/custody screens to `src/evidence/`.
`src/components/States.tsx` provides loading,
empty, error, and unavailable components. Case states reflect actual requests.

CSS variables in `src/styles/tokens.css` define dark surfaces, readable text, blue
accents, focus and semantic colors. System fonts avoid third-party requests.
The sidebar becomes a native modal navigation dialog below 900px. Keyboard users
get a skip link, route-heading focus, visible focus indicators, modal focus trapping,
Escape dismissal, and focus restoration. Layouts collapse to one column on small
screens; reduced-motion preferences are respected. Connection and placeholder
states use explicit text rather than color alone.

## Development security boundary

The development and preview servers bind to `127.0.0.1`, use fixed ports, disable
CORS, and restrict allowed hosts. Vite's filesystem allowlist contains only
`frontend/`; it does not expose the repository root or evidence storage. No secrets
belong in `VITE_*` variables, which would be bundled into browser code.

The development proxy retains the fixed target **`http://127.0.0.1:8080`**. It allows
only exact GET requests to `/api/auth/me`, `/api/auth/csrf`, `/api/cases`,
`/api/cases/{UUID}`, `/api/cases/{UUID}/evidence`,
`/api/cases/{UUID}/evidence/{UUID}`, `/api/cases/{UUID}/evidence/{UUID}/download`
and `/actuator/health`, plus exact `POST /api/cases`,
`POST /api/cases/{UUID}/memberships`, `POST /api/cases/{UUID}/evidence`
and `POST /api/cases/{UUID}/evidence/{UUID}/verify`. Custody additionally permits
exact `GET /api/cases/{UUID}/evidence/{UUID}/custody`,
`POST /api/cases/{UUID}/evidence/{UUID}/custody/requests` and
`POST /api/cases/{UUID}/evidence/{UUID}/custody/requests/{UUID}/{action}`,
where action is exactly `accept`, `reject`, `cancel` or `expire`.
Only evidence-list pagination and custody history's single canonical safe-integer
`after` parameter support queries; other query variants are rejected.
All other `/api` and `/actuator` requests, including all other mutations, are rejected
locally with 404. There is no configurable remote target, wildcard CORS, WebSocket
proxy, cookie rewriting, or TLS-validation bypass. The interface does not invoke
business routes beyond case creation/discovery/details, membership grants,
evidence metadata GETs, raw evidence upload, download, verification and custody.
Unsupported commands, aliases and query variants remain denied.

Vite skips its built-in allowed-host check under HTTPS. Explicit middleware enforces
`127.0.0.1:5173` Host/HTTP2 authority and, when present, the exact local Origin on
development requests and WebSocket upgrades. Host and HTTP/2 `:authority` are
checked independently: at least one is required, and every supplied value must
exactly match the loopback host and port. Conflicting values cannot mask each
other; malformed, duplicate/array, whitespace, userinfo and alternate-port values
are rejected. The installed Vite implementation uses Node's HTTP/2 TLS server
with HTTP/1.1 compatibility. Unit checks cover header combinations and the browser
suite sends actual HTTP/2 requests for matching/conflicting authorities, Origin
denial, mutation denial and evidence-route denial. Preview separately enforces its HTTP
origin and port. Cross-origin requests are rejected without permissive CORS. See
[Vite's HTTPS and host behavior](https://vite.dev/config/server-options).
Local proxy policy and route protection are defense in depth; backend authorization
remains mandatory on every request. Production same-origin HTTPS hosting and SPA
fallback require a separate deployment design; Vite preview is not that deployment.

## Browser authentication and CSRF contract

- `GET /api/auth/me`: explicit `Authorization: Basic ...` on every call; identity
  `{id, username, roles: [{authority: "ROLE_INVESTIGATOR"}]}`. The UI validates and
  displays only ADMIN, INVESTIGATOR, ANALYST and AUDITOR roles. This cookie-free
  identity probe uses `credentials: omit` to prevent a 401 challenge from taking
  over the login form with browser-managed authentication. Its explicit
  Authorization header is still sent. All requests retain same-origin mode.
- `GET /api/auth/csrf`: explicit Basic plus `credentials: same-origin`; expects
  `{headerName: "X-CSRF-TOKEN", token}` and retains the HttpOnly session cookie
  through the browser. Backend sessions contain CSRF state, not authentication.
- Requests use same-origin mode, no-store caching, no referrer and redirect rejection.
  Identity and business GETs use `credentials: omit` with the explicit Basic
  header. This prevents a real 401 challenge from entering browser-managed HTTP
  authentication. `/api/auth/csrf` and unsafe requests use `same-origin`
  credentials to preserve the session-bound CSRF flow. The backend challenge is
  unchanged upstream; see the narrow UI edge behavior below.
  No credentials or CSRF tokens go into URLs, storage, logs or observable client
  state. Backend error bodies are never displayed. 401 clears the local context;
  403 reports a fixed denial. Creation distinguishes 400 field rejection and 409
  conflict; POST network/5xx, malformed success and unexpected status responses
  explicitly warn that creation may already have committed.
- `authentication.request` fetches a current token before each unsafe call and
  sends it with the session cookie. Case creation and membership grants use this path once per submit;
  there is no automatic retry after token failure, denial or ambiguous outcome.
- The default backend cookie is Secure, HttpOnly, SameSite=Strict with a 15-minute
  idle session timeout. Tokens stay transient in request scope; none are persisted.
  Loss of the CSRF session requires a fresh token, not a production security change.

## Local sign-out and limitations

**Local sign-out** clears the private Basic header and identity, aborts outstanding
authenticated requests and advances the client generation. Responses and response
bodies from an old context cannot restore an identity or clear a newer account.
The login page is shown immediately. `pagehide` also clears the context to avoid
retaining it through the browser back/forward cache. Case state is scoped to that
same context and unmounted on sign-out.

There is no invented server logout endpoint. Local sign-out does not revoke or
invalidate server credentials, clear the browser's internal Basic authentication
cache, erase the shared HttpOnly CSRF cookie, sign out other tabs, or recall requests
already accepted by the server. The backend sends `WWW-Authenticate: Basic` on 401;
native prompts/cache behavior can vary by browser. Explicit application headers do
not provide control of that browser-managed cache. There is no automatic sign-in.

The application writes no credentials to localStorage, sessionStorage, IndexedDB,
cookies or URLs. Browser password-manager settings, extensions, developer tools,
process-memory inspection and same-origin script compromise remain outside this
guarantee. JavaScript strings cannot be reliably zeroized. HTTPS protects transport,
not a compromised browser. An inactivity lock is deferred; close/refresh or use
local sign-out when leaving the workstation.

## Isolated real-backend acceptance

With the prerequisites in [the demo guide](demo.md), the built JAR, Node/frontend
dependencies, OpenSSL, Docker, the cached PostgreSQL image and free ports 8080/5173:

```powershell
python scripts/demo/frontend_auth.py --build-backend --java "$env:JAVA_HOME\bin\java.exe"
```

Set `JAVA_HOME` to JDK 21. `--build-backend` requires clean committed backend
inputs and records the revision and executable digest. It runs clean package
with test execution skipped, so it does not replace full verification and removes
earlier `target/` reports. Omit it only to use a deliberately selected existing JAR.

Run this as the ordinary host user (the private-directory owner). It uses the
existing offline provisioning path and disposable tmpfs PostgreSQL fixture with
generated ADMIN, manager and nonmanager INVESTIGATOR, ANALYST and AUDITOR identities. Passwords pass to the browser subprocess
through a private pipe, never argv or files. It starts the unmodified backend with
Secure cookies enabled and the real HTTPS Vite proxy. One synthetic case is seeded
through the supported case-creation API before the browser starts. The fixture
explicitly pairs a fresh CSRF token with its matching Secure/HttpOnly/Strict
session cookie over the same trusted loopback hop used by Vite; cookie flags and
CSRF enforcement are unchanged. The browser creates a second synthetic case
through the form and confirms its 201/Location, exact fields, discovery and details.
It checks missing/invalid CSRF, required/invalid fields and ADMIN creation denial
against the real backend, acquiring a fresh token before each protected attempt.
The browser grants ANALYST membership through the form, checks the exact 201 DTO
and duplicate 409, and grants INVESTIGATOR responsibility through the same real
endpoint. New members can read only their assigned case; neither an ANALYST nor
an INVESTIGATOR without MANAGER responsibility can grant access. ADMIN and a
nonmember investigator are denied. Missing/invalid CSRF, malformed fields,
nonexistent targets and incompatible roles are rejected. Operator-only read SQL
checks exact `MEMBERSHIP_ASSIGNED`/`MEMBERSHIP_DENIED` counts and the active rows,
including no service grant/denial audit from validation, CSRF, authentication or
duplicate failures. Stage 4A then adds database-only synthetic metadata fixtures,
a real AUDITOR case grant and the metadata acceptance described above. Stage 4B
then uploads a small synthetic byte sequence, loses the accepted response, retries
with the same key, and checks one acquisition, conflict/CSRF/size/role denials,
SHA-256, encrypted file format/size, success/denial audit counts and original
upstream Basic challenges. Later stages additionally exercise real investigator/
analyst downloads, all five integrity observations, audit failure, authorization
denials, and unchanged originals. Stage 5 additionally checks browser custody
request/accept/reject/cancel/explicit expiry, bounded history pages and latest-tail
reads, competing transitions, authorization denials, lost acknowledgements and
exact retries, required-audit rollback, unchanged originals and no byte access for
the custody target. Expiry and long-history fixtures are confined to the owned
disposable database. See [custody validation details](frontend-custody.md#validation).
The isolated browser has no persistent profile, traces, screenshots
or video. This test alone accepts its ephemeral self-signed certificate; it does
not install trust or modify browser/OS security settings.

The harness checks real invalid-credential 401 handling, identity/roles, Secure,
HttpOnly and Strict cookie flags, replacement after CSRF session-cookie loss,
list/detail GETs and their exact six-field responses, missing and nonmember 404,
local sign-out, switching identities, a fresh login to the same account, and
refresh requiring credentials. Error bodies are inspected with a separate real
HTTPS API request because the application intentionally discards them; browser
404 status and ambiguous UI messages are also required.

A real authorized case response is held and its delivery attempted after sign-out
and a different account's empty list is displayed. The private client must reject
late work, and no former title/description may reappear. Node tests separately
exercise delayed bodies and late failures even when mocked cancellation is ignored.

An operator-only SQL update inside the owned disposable container deactivates the
fixture investigator before a business GET and, separately, after fresh-CSRF
bootstrap but before the actual creation or membership POST. The browser must receive an actual 401, clear the application context and display
login. Read responses retain `WWW-Authenticate: Basic realm="Realm"`. The UI edge
removes the challenge only on the cookie-bearing POST/CSRF calls; a separate
owned-loopback request verifies that the disabled account still receives the
unchanged upstream POST challenge. A disabled account before CSRF bootstrap must
produce 401 without sending a POST. The intercepted real POST must be sent once. A Chromium CDP monitor counts and cancels native HTTP-auth interactions
so a regression cannot leave an unattended prompt hanging; success requires zero
native events and no monitor failure. The fixture is reactivated for subsequent
account switching and case access. This is test-data setup, not a new endpoint or
a backend authorization change. Standalone actions and held responses are bounded;
a fixed-stage browser deadline falls back to the existing ownership cleanup.

The harness owns
and stops only its own processes/container, using the existing ownership-checked
container cleanup. Before releasing the private input pipe, Python contains the
browser runner in a Windows Job Object (with kill-on-close) or runs it in a
dedicated forked Linux subreaper. The Linux supervisor starts with no children;
the Java server and any pre-existing caller children remain outside its ownership.
It requires one thread and default child-wait semantics, including clearing
auto-reap flags. All of its subsequent children and adopted orphans belong to the
test branch, even when browser children detach or reparent.

Linux `/proc` enumeration is used only to discover direct-child candidates. Before
signalling, `waitid(P_PIDFD, ..., WNOWAIT)` must confirm that the PID handle refers
to this supervisor's child, with ancestry/birth-time checks as an extra guard.
Stopping parents causes surviving descendants to be adopted and checked in turn.
An empty traversal cannot prove
termination. Only `waitid(P_ALL, WEXITED | WNOHANG | __WALL)` reporting `ECHILD`
permits cleanup success. `None` means children still exist; returned exit records
are reaped before checking again. `__WALL` includes non-SIGCHLD clone children.
The supervisor verifies this before sending a successful result over its private,
non-inheritable pipe, and the caller also requires its clean exit. Failure,
timeout, malformed results or uncertain termination produce failure. See the
[kernel wait semantics](https://man7.org/linux/man-pages/man2/waitpid.2.html) and
[subreaper ownership](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html).

Both platforms verify termination on normal completion, timeout and errors.
Unsupported platforms or missing kernel facilities fail closed. Linux requires
CPython fork/waitid, Linux 5.4+ PID-handle waiting, subreaper support and readable
process metadata. No
privileged cgroup setup, external process-management dependency or name/port-based
termination is used. The brief retry backoff and cleanup deadline affect pacing
and failure bounds; they do not establish the termination proof.

JavaScript requests shutdown through its exact frontend child's IPC channel and
requires a successful exit. Browser-close failures do not skip frontend shutdown;
shutdown errors/timeouts are reported using fixed messages. Python independently
terminates and verifies the entire owned tree. It never searches for processes by
name or port. The existing Java/container cleanup still runs after browser failure.
The runner strips Node preload/coverage and driver-debug environment overrides.
Captured browser/driver output is never persisted: `browser.log` contains only a
fixed pass/fail summary with an allowlisted failure stage. The input gate uses a
non-newline byte, avoiding Windows text-pipe newline translation.
The cleanup regressions run in existing Python CI discovery, including native
orphan/timeout tests that require a separately created process to remain alive.
Ignored private diagnostics and synthetic certificate material
may remain under `tmp/` after forced Windows process termination. No retained
credentials, real evidence or persistent database is used.

## Executed milestone 2 validation

Linux race correction on 2026-11-12: all 76 existing/extended Python CI tests passed
on Windows, including 32 cleanup tests. The Ubuntu WSL cleanup suite passed all
34 tests, with two Linux-only live-kernel cases: an actual fork and adoption
during deliberately stale enumeration, and a negative control restoring the old
empty-snapshot success condition. The latter is rejected by an independent
kernel-state assertion and cleans its synthetic descendants. Both platforms also
verify that an outside fixture process remains alive. Regressions cover kernel
wait failures, pre-existing-child rejection, clone-child flags, PID-handle child
ownership, empty enumeration, malformed supervisor results and bounded timeout/
termination failures. `git diff --check` passed.

The final correction changes only process management, its Python regressions and
this documentation (plus the local ignored plan). Windows Job Object code is
unchanged. Authentication, backend code, migrations, dependencies and CI workflows
are unchanged. Earlier frontend, Java and real HTTPS authentication results below
remain their previous baseline; they were not rerun for this Linux-only correction.
The positive guarantee assumes a functioning trusted kernel and this controlled,
single-threaded supervisor. Permission/API failures and deadline expiry fail
acceptance; they do not assert termination. External SIGKILL, host failure or a
compromised host can interrupt cleanup and leave processes or ignored diagnostics.
GitHub-hosted Ubuntu execution remains pending; Ubuntu WSL is the executed Linux
environment.

Final security-review corrections on 2026-11-12 passed all 63 Python CI regressions:
23 existing CI checks, 21 report-gate tests, and 19 cleanup tests. The cleanup suite
also passed separately in Ubuntu WSL, including native orphan/timeout cases that
preserve another process. All 21 Node tests (including six JavaScript cleanup
regressions), 20 mocked desktop/mobile browser tests and the actual report gate
passed. Typecheck, lint, build, npm audit (zero vulnerabilities) and whitespace
checks passed. A restricted Windows test run completed its cases but stalled at
Playwright teardown; only its verified test trees were stopped, and the full
host-user rerun completed successfully.

Real Windows Chrome HTTPS/backend acceptance was rerun with verified process-tree
cleanup and passed. Its isolated container was confirmed absent afterward.
The first handshake attempt exposed Windows newline translation; the corrected
non-newline gate passed a native Node check and the complete real acceptance.
The 172-test Java result below remains the prior backend baseline; Java code,
migrations, dependencies and workflows were not changed or redundantly rerun for
these harness/report corrections. Native Ubuntu cleanup is verified in WSL;
GitHub-hosted Ubuntu execution remains pending. Forced termination of the Python
supervisor or host can still interrupt Linux cleanup and retain ignored diagnostics.

Initial milestone acceptance:

Windows acceptance on 2026-11-12 passed typecheck, lint, production build, all 15
Node client/proxy tests, all 20 mocked desktop/mobile browser tests, 17 frontend
report-gate regressions and the gate against the actual reports. npm audit reported
zero vulnerabilities. `git diff --check` passed. No dependency upgrade was needed.

Separately, real Chrome acceptance passed through the HTTPS proxy to the unmodified
Spring Boot application with Secure cookies enabled and disposable PostgreSQL
17.11-alpine. An initial real 401 Basic challenge blocked the login flow when
browser-managed credentials were enabled on `/me`; the identity probe now omits
those credentials while retaining the explicit Authorization header. The real
invalid-credential test and a mocked challenge-header regression pass. Cookie
attributes, CSRF renewal after cookie loss, local sign-out, account switching and
refresh were verified. Each disposable run confirmed removal of its own container.
No real mutation was exercised by this browser test.

The existing full Maven `clean verify` and coverage/report gate passed all 172
Java tests (24 unit/MVC, 148 integration), with zero failures, errors or skips.
No backend Java source, migration or CI workflow changed. These Windows/Chrome
results do not establish Firefox, Safari, hosted Linux CI or production hosting
behavior. Direct API browsing and later cookie-bearing 401 challenges may still
invoke browser-managed Basic UI/cache behavior; local sign-out cannot control it.

## Former minimatch override (removed 2026-12-16)

`package.json` previously overrode minimatch to **11.0.1** for
[GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249), because
npm 11.19.1 retained nested vulnerable 10.2.6 copies under parent-scoped overrides
(consistent with [npm issue #10137](https://github.com/npm/cli/issues/10137)).

New advisories then failed the unfiltered `npm audit` CI step: cross-spawn 7.0.0-7.1.0
([GHSA-ghv9-86vm-4v8m](https://github.com/advisories/GHSA-ghv9-86vm-4v8m),
[GHSA-m6qr-m48x-3xhh](https://github.com/advisories/GHSA-m6qr-m48x-3xhh),
[GHSA-w3gc-668g-rf8f](https://github.com/advisories/GHSA-w3gc-668g-rf8f)) and
minimatch 7.4.0-11.0.7
([GHSA-cf2h-pxjq-68xw](https://github.com/advisories/GHSA-cf2h-pxjq-68xw),
[GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4)), both
reached only through the lint toolchain. The override's removal condition was met by
upstream ranges, not by an npm fix: ESLint 10.17.0 and @eslint/config-array 0.23.7
declare minimatch `^11.0.5` and @typescript-eslint/typescript-estree 8.76.0 declares
`^11.0.1`.

The override was removed and the lockfile updated within the existing `package.json`
ranges: ESLint 10.17.0, @eslint/config-array 0.23.7, typescript-eslint and
@typescript-eslint/* 8.76.0, a single minimatch 11.0.13 and cross-spawn 7.1.2, with
related transitive updates (ignore, brace-expansion, eslint-scope); esrecurse and
@types/esrecurse were dropped. With Node 24.22.0 and npm 11.19.1,
`npm ci`, `npm audit` (0 vulnerabilities), typecheck, lint, build, all Node and
browser tests and the report gate passed. The audit step remains unfiltered.

## Before business integration

Continue with one authorized workflow at a time. Scope domain caches and pending
work to the current identity, recheck server authorization, extend the proxy only
for the newly authorized endpoints/methods, and preserve fresh-CSRF/no-unsafe-retry
semantics. Add real mutation/expired-session tests for that slice. Production TLS,
additional browser/assistive-technology review and any authentication redesign are
separate work. Do not disable CSRF or claim server logout.

Membership rosters, identity directories, general audit queries, and server logout
are not available APIs. Case discovery currently stops at 100 results; metadata
pages are live views; READY is not an integrity observation. Custody history is not
a general audit feed. Future screens must preserve these distinctions.

## Milestone 3A files and remaining work

Final-review corrections verified on Windows/Chrome, 2026-11-13: all 29 Node tests,
36 desktop/mobile tests (including actual TLS HTTP/2 requests) and 80 Python CI
regressions passed with zero failures/skips. Typecheck, lint, production build,
the actual report gate, npm audit (zero vulnerabilities), and whitespace checks
passed. Case unit/browser suites remain mocked; the separate isolated real
HTTPS/backend acceptance passed the case and authentication checks above with
zero unexpected native-auth events. Secure cookies, CSRF renewal and the backend
Basic challenge are preserved.

Five preliminary live attempts failed: two outer timeouts, two fixed-stage
timeouts while inspecting the application's discarded 404 response body, and a
native-auth acceptance-gate failure with cookie-bearing reads. Harness navigation,
deadlines and separate error-body inspection were corrected. Authenticated
business reads now omit browser-managed credentials while retaining explicit
Authorization. The final live run passed; every failed and successful run
confirmed owned-tree termination and absence of its container. Browser diagnostics
retain only fixed summaries, never raw driver output or API payloads. Forced
termination may leave ignored ephemeral test TLS files under `tmp/`.

Initial Milestone 3A validation on Windows/Chrome, 2026-11-13: typecheck, lint and production build
passed; all 28 Node tests and 34 mocked desktop/mobile browser tests passed with
zero failures/skips. All 77 Python CI regressions and the report gate against the
actual final reports passed. npm audit reported zero vulnerabilities;
`git diff --check` passed. The restricted Windows browser run stalled at teardown;
only its verified test process tree was stopped. Host-user reruns completed and
shut down successfully. No backend Java tests or live case acceptance were rerun;
the existing backend authorization tests were inspected as contract evidence.

Runtime: `frontend/src/cases/api.ts`, `frontend/src/cases/Cases.tsx`,
`frontend/src/auth/client.ts`, `frontend/src/features/Page.tsx`,
`frontend/src/app/App.tsx`, `frontend/src/app/routes.ts`, `frontend/src/styles.css`.

Boundary/tests: `frontend/config/proxy-policy.ts`, `frontend/tests/proxy.test.ts`,
`frontend/tests/cases-api.test.ts`, `frontend/tests/browser/cases.spec.ts`,
`frontend/tests/browser/auth-fixture.ts`,
`frontend/tests/browser/authentication.spec.ts`,
`frontend/tests/browser/foundation.spec.ts`, `frontend/tests/auth-client.test.ts`,
`frontend/config/local-boundary.ts`, `frontend/vite.config.ts`,
`frontend/tests/integration/authentication.mjs`, `scripts/demo/frontend_auth.py`,
`scripts/ci/frontend_reports.py`, `scripts/ci/test_frontend_reports.py`,
`scripts/ci/test_frontend_cleanup.py`. Documentation: this file, `docs/demo.md` and local ignored
`PLANS.md`. No package, lockfile, backend, migration or workflow change.

Deferred: case creation/membership commands, evidence/custody workflows, backend
case pagination, production HTTPS hosting, additional browser/assistive-technology
review and GitHub-hosted Ubuntu execution. Cookie-bearing CSRF/command challenge
behavior remains outside this read-only slice. No commit or push.

## Milestone 2 files

Runtime:
`frontend/src/auth/client.ts`, `frontend/src/auth/Login.tsx`,
`frontend/src/app/App.tsx`, `frontend/src/app/routes.ts`,
`frontend/src/features/Page.tsx`, `frontend/src/styles.css`.

Development/test configuration:
`frontend/config/local-boundary.ts`, `frontend/vite.config.ts`,
`frontend/package.json`, `frontend/playwright.config.ts`.
The existing `frontend/config/proxy-policy.ts` is unchanged.

Tests and isolated acceptance:
`frontend/tests/auth-client.test.ts`, `frontend/tests/proxy.test.ts`,
`frontend/tests/browser/auth-fixture.ts`,
`frontend/tests/browser/authentication.spec.ts`,
`frontend/tests/browser/foundation.spec.ts`,
`frontend/tests/https-test-server.mjs`,
`frontend/tests/integration/authentication.mjs`,
`frontend/tests/integration/cleanup.mjs`,
`frontend/tests/process-cleanup.test.ts`,
`scripts/demo/frontend_auth.py`, `scripts/demo/process_cleanup.py`.

CI report coverage:
`scripts/ci/frontend_reports.py`, `scripts/ci/test_frontend_reports.py`,
`scripts/ci/test_frontend_cleanup.py`.

Documentation:
`docs/frontend.md`, `docs/security-model.md`, `docs/demo.md`.
The local, Git-ignored `PLANS.md` was also updated.

## Stage 4D: explicit evidence integrity observations

See [the verification workflow](frontend-verification.md) for the exact empty POST and fresh session-bound CSRF contract, bounded strict JSON, five outcome meanings, cancellation/account isolation, exact proxy policy and acceptance evidence. This adds transient backend observations to evidence details; acquisition metadata and READY publication status remain unchanged.
