# Stage 4D: evidence integrity observations

Evidence details provide an explicit **Verify Integrity** control to INVESTIGATOR and ANALYST identities. Role-based visibility is only a UI affordance. The unchanged backend requires an active investigator with active MANAGER/INVESTIGATOR case membership, or an active analyst with active ANALYST membership. ADMIN, AUDITOR, inactive users, nonmembers and custody alone receive no bypass. The service rechecks policy under shared database row locks before returning an observation.

## HTTP contract

Each explicit attempt obtains a fresh authenticated `GET /api/auth/csrf`, then sends exactly one empty `POST /api/cases/{caseId}/evidence/{evidenceId}/verify`. Both use explicit Basic authorization, `Accept: application/json`, same-origin session cookies, no-store fetch caching, no redirects and no referrer. The POST includes the fresh session-bound `X-CSRF-TOKEN`. No client digest, filename, request content type or idempotency key is sent. Credentials and tokens remain private in memory; none are placed in URLs or browser storage.

Only HTTP 200 with JSON containing exactly one `outcome` property completes an observation. The response must have application/json (optionally UTF-8 charset), Cache-Control no-store, no Content-Encoding/Content-Range, and valid matching canonical Content-Length if supplied. Both the CSRF and observation JSON bodies are read incrementally into bounded buffers of at most 4096 bytes. Invalid UTF-8, malformed/truncated/oversized JSON, extra fields and unknown outcomes fail closed. Existing JSON callers retain their contracts; caller abort/context checks and bounded reading are opt-in.

| Outcome | Meaning shown to the user |
| --- | --- |
| VERIFIED | Backend AES-GCM authentication passed and plaintext SHA-256 matched the recorded acquisition digest for this observation. |
| MISMATCH | GCM authentication passed, but plaintext SHA-256 differed from the acquisition digest. Integrity was not confirmed. |
| MISSING | The encrypted object could not be found. Integrity was not confirmed. |
| AUTHENTICATION_FAILED | GCM authentication failed; the response does not establish whether content, metadata or key problems caused it. |
| ERROR | Checks could not complete, potentially because of storage, representation, metadata or key problems. Integrity was not confirmed. |

All five are HTTP 200 results; only VERIFIED is a positive integrity observation. READY remains publication status, and acquisition metadata is unchanged. No permanent badge or invented server verification timestamp is shown. Verification does not establish provenance, authenticity, legal admissibility, custody, continuing integrity or successful downloading.

400 is a rejected request; 401 clears only the current authentication generation; 403/404 deny or conceal access; 409 means the target is not ready. 503, network loss, timeout, invalid responses and other ambiguous failures cannot confirm an observation. Backend error bodies are discarded. A request already dispatched may have committed audit records even when the browser receives nothing. There is no idempotency or reconciliation API: another explicit attempt creates another audit operation. No automatic retries occur.

## Isolation and proxy

One synchronous operation reference prevents duplicate verification submissions. Pending state clears any earlier observation. The component cancels on authentication notification, route disposal and unmount. The client checks generation, abort and operation/path context before CSRF dispatch, before POST dispatch, before status handling (including 401), around each body read and at EOF. A synchronous pathname check closes the interval before React route disposal. Late account responses cannot restore results or sign out a newer account. Verification and download have independent operation controllers.

The proxy adds only canonical UUID POST verification URLs and suppresses native Basic challenges only for explicit Basic 401s on that cookie-bearing route. GET, other methods, queries, trailing slashes, encoded variants and custody mutations remain denied. Host, Origin, HTTPS, HTTP/2 authority, CORS and fixed loopback backend restrictions are unchanged. Production requires a trusted HTTPS edge with equivalent restrictions; the development proxy is not a production deployment.

## Backend and acceptance

No backend implementation, migrations or dependencies change. EvidenceReadService retains bounded private storage reads, EV01/AES-256-GCM/AAD authentication, plaintext SHA-256 comparison, shared admission capacity, final authorization rechecking and required audit transactions. An AUTHORIZED event and a completed observation use the same attempt ID; failed required persistence returns 503. Verification never releases plaintext or emits download delivery events. Application plaintext is cleared by the backend. Acquisition, ciphertext and custody are unchanged by verification.

The opt-in acceptance runner uses its existing isolated PostgreSQL container, synthetic identities, private storage, external ephemeral key, HTTPS edge and owned process scopes. `--build-backend` requires clean committed backend inputs, performs Maven clean package with the selected JDK, verifies the revision/input set again and records only source revision and executable SHA-256 in a sanitized provenance report. Frontend changes remain uncommitted. The ephemeral key reaches fixture construction only through the private pipe and is never included in reports.

Fresh positive uploads cover investigator/analyst observations, denied roles/cross-case/inactive users, missing/invalid CSRF, live revocation before dispatch, a deliberately lost successful response and required audit failure. Separate disposable uploads cover missing ciphertext, valid-tag/wrong-plaintext MISMATCH, invalid tag and malformed representation ERROR. The MISMATCH fixture uses the same AAD/key construction as the existing Java regression; production encryption is unchanged. Original positive ciphertext and acquisition/content/ingestion/custody snapshots must remain equal. Fault targets retain unchanged database snapshots and exact expected audit sequences. Cleanup uses owned process handles and immutable container identity plus run label, never process-name or port-based termination.

Node/browser identity gates explicitly require every named verification test once and reject missing, duplicate, skipped or retried required results. Desktop and mobile Chrome viewports test keyboard use, axe accessibility, schema/header/status rejection, fresh CSRF, duplicates, timeout, distinct account UUIDs, late headers/401s, body cancellation and independent download. Real acceptance remains opt-in outside hosted CI. Java regression tests also cover crypto faults, database/audit failure and final authorization rechecking.

## Limits

Observations are transient and time-specific. Cancelling cannot undo backend audit work; refresh/navigation loses the UI result. The backend response supplies no attempt ID, server timestamp or history/reconciliation endpoint. Backend admission is shared with downloads, and large evidence requires bounded server memory. Key rotation/KMS, coordinated backups, single-instance storage and privileged host/database trust remain existing deployment limitations. Other browser engines, physical devices and manual assistive-technology testing require separate validation. The real UI revocation fixture revokes before POST; the existing Java read-service regression exercises revocation after decryption. No production fault injection is performed.

## Executed evidence (2026-11-15)

Windows JDK 21 clean verify passed all 172 Java tests (148 integration, 24 unit/security/storage/crypto/custody), with zero failures/errors/skips and the Maven report gate passed. The first attempt selected an older JAVA_HOME and stopped at compilation; the corrected JDK 21 run passed. The subsequent acceptance clean package intentionally rebuilt the executable without rerunning tests. Sanitized pre-build suite counts remain in ignored `tmp/stage4d-java-report-counts.json`; the full lifecycle output remains in ignored `logs/maven-verify.log`.

Typecheck, lint and production build passed. All 78 Node tests, 91 Windows Python CI regressions and 33 demo/provenance/cleanup regressions passed. npm audit reported zero vulnerabilities. Gitleaks history and tracked/unignored worktree scans passed. The final complete frontend run passed all 78 Node and 108 desktop/mobile Chrome browser tests, with no skips or retries; the actual frontend report identity gate passed. Missing/duplicate/skipped verification identities are also covered by Python regressions.

Real HTTPS/Chrome/Spring Boot/PostgreSQL acceptance exited zero using a freshly source-built executable. Selected revision: `3a944137eaeab014f61f86c37882ef7d28bd89df`. Executable SHA-256: `5da9c45ea1c5a169f3fae49d3f90fd3ea9aab48835a06f7c36371c7cf2af3bf0`. The sanitized `backend-provenance.json` and `browser.log` are in the ignored, private runtime directory `tmp/vault-frontend-auth-zi3pe0_g/`. The recorded digest was independently compared to the actual executable after acceptance.

The intact synthetic target recorded three VERIFY/VERIFIED observations (investigator, analyst and deliberately discarded successful response), five DENIED events and four null-actor HTTP_REJECTED events. Valid CSRF was retained for inactive-user authentication tests so CSRF filtering did not mask the 401. A browser identity deactivated after fresh CSRF received a 401 without a native Basic challenge and returned to login. Required INSERT failure produced no completed UI observation. Acquisition/content/ingestion/custody snapshots and original ciphertext remained equal. Each of four separate fault targets recorded exactly AUTHORIZED followed by its expected MISSING, MISMATCH, AUTHENTICATION_FAILED or ERROR observation; their database snapshots remained unchanged. No VERIFY emitted a download release/delivery event. The native authentication monitor observed no unexpected challenges.

Earlier acceptance attempts stopped on a legacy metadata wording assertion and an inactive-user fixture that omitted CSRF; both owned environments were cleaned up before correction. The final run includes the corrected fixtures and all requested outcomes. Earlier full browser testing exposed the legacy upload test's canonical verification-POST denial assertion; it now retains verification GET denial and checks noncanonical POST variants.

Owned browser/frontend/Java processes and the ownership-labeled database container were cleaned up. A read-only Docker inventory confirmed no harness-labeled containers remained. Private synthetic ciphertext and diagnostics remain ignored with restricted ACLs; runtime credentials and encryption keys were not saved. No unrelated processes or containers were terminated. Hosted Ubuntu Actions, other browser engines, physical devices and manual assistive-technology testing were not executed locally.

## Exact uncommitted scope

Modified (18):

- `docs/demo.md`
- `docs/frontend.md`
- `docs/security-model.md`
- `frontend/config/proxy-policy.ts`
- `frontend/src/app/App.tsx`
- `frontend/src/auth/client.ts`
- `frontend/src/evidence/EvidenceDiscovery.tsx`
- `frontend/src/features/Page.tsx`
- `frontend/tests/browser/download.spec.ts`
- `frontend/tests/browser/evidence.spec.ts`
- `frontend/tests/browser/upload.spec.ts`
- `frontend/tests/integration/authentication.mjs`
- `frontend/tests/integration/download.mjs`
- `frontend/tests/integration/evidence.mjs`
- `frontend/tests/proxy.test.ts`
- `scripts/ci/frontend_reports.py`
- `scripts/ci/test_frontend_reports.py`
- `scripts/demo/frontend_auth.py`

New (7):

- `docs/frontend-verification.md`
- `frontend/src/evidence/VerifyEvidence.tsx`
- `frontend/src/evidence/verify.ts`
- `frontend/tests/browser/verify.spec.ts`
- `frontend/tests/integration/verify.mjs`
- `frontend/tests/verify.test.ts`
- `scripts/demo/test_frontend_auth.py`

No backend, migration, dependency, workflow or GitHub PR changes are included. PLANS.md remains ignored and unstaged. All work remains uncommitted on `feat/frontend-evidence-verification`.
