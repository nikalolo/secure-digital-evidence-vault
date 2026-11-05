# Phase 1B.2: secure retrieval and integrity observations

This phase adds read-only evidence delivery and independent verification to the accepted Phase 1B.1 acquisition format. No transfer, metadata editing, report, frontend or key-rotation workflow is added.

## Endpoints and permission rules

| Endpoint | Result |
| --- | --- |
| `GET /api/cases/{caseId}/evidence/{evidenceId}/download` | Verified original bytes as an attachment |
| `POST /api/cases/{caseId}/evidence/{evidenceId}/verify` | JSON containing only `outcome`; no plaintext |

Both require an active authenticated identity and active, role-compatible membership in the specified case. INVESTIGATOR requires MANAGER or INVESTIGATOR responsibility; ANALYST requires ANALYST responsibility. ADMIN has no bypass. AUDITOR membership permits neither endpoint. Possessing custody alone grants no read permission. Existing Basic authentication, TLS requirements and CSRF cookie/token handling apply; verification requires CSRF. Services enforce policy outside HTTP and reject ambient transactions.

Unknown evidence, cross-case targets, and unauthorized case access return the same 404. Only READY evidence is eligible; STAGING and FAILED return 409 after authorization. Authentication failures return 401; CSRF/filter rejection returns 403 (or 401 when authentication is required). Invalid UUIDs return bounded 400 responses. Resource saturation and required database/audit failures return 503. No storage path, storage UUID, nonce, key identifier, secret, filename or baseline digest is returned by verification or error responses.

Verification returns HTTP 200 with `{"outcome":"VERIFIED"}` or one of the failure observations below. HTTP 200 acknowledges a persisted observation, not necessarily intact evidence. Clients must inspect the outcome. Downloads return 409 without an attachment or evidence bytes on any failed observation.

| Outcome | Meaning |
| --- | --- |
| VERIFIED | GCM authenticated and independently calculated plaintext SHA-256 matched acquisition |
| MISMATCH | Valid GCM plaintext differs from the acquisition SHA-256 |
| MISSING | Encrypted object was absent when opened |
| AUTHENTICATION_FAILED | GCM authentication tag rejected (including a wrong key with the same ID) |
| ERROR | Invalid object format/length, absent/inconsistent content metadata, unavailable key version, or storage/cryptographic error |

Changing the stored hash normally invalidates AAD and produces AUTHENTICATION_FAILED rather than MISMATCH. The MISMATCH regression deliberately builds a valid GCM tag over different plaintext with the original AAD to exercise the independent digest comparison. Failure categories are observations, not attribution of the cause or an assertion that a wrong key proves tampering.

## Retrieval flow and resource bounds

1. Reload identity policy. In a short transaction, authorize under shared identity/membership locks, select acquisition/content by both IDs, and commit an AUTHORIZED event (or DENIED for inaccessible/unknown targets).
2. Reject non-READY content. Acquire a shared download/verification permit before filesystem reading. Default two permits, configurable `VAULT_EVIDENCE_CONCURRENT_READS` from 1 to 8. Excess calls persist BUSY and return 503.
3. Use the existing protected no-follow storage reader with one size snapshot, bounded allocation and EOF probe. The absolute V1 plaintext ceiling is 16 MiB, ciphertext ceiling 16 MiB + 32 bytes. Lowering the upload limit does not strand older acquisitions.
4. Use the unchanged EV01 encoding, key selection, nonce/header/length checks and canonical AAD from Phase 1B.1. Java AES-256-GCM `doFinal` validates the tag before returning plaintext; independently recalculate SHA-256 and compare to the immutable acquisition digest.
5. Recheck authorization under shared locks. Commit the observation and, for a valid download, RELEASE_AUTHORIZED together. Concurrent privileged revocation precedes this check or waits for its commit. If revoked, persist DENIED and release no bytes or verification result.
6. Download synchronously to the servlet response only after commit. Hold the permit through writing and flushing, then append SERVER_WRITE_COMPLETED or DELIVERY_FAILED. Wipe the application plaintext array and release the permit in `finally`; verification wipes the array without delivery.

No plaintext temporary files, servlet multipart parsing, unauthenticated streaming, previews or execution are introduced. JCE and servlet memory copies exist: budget several multiples of 16 MiB per admitted read, independently of upload admission. Admission spans slow response writing, so slow recipients can occupy capacity. Configure proxy deadlines, connection/request/rate limits, JVM budget, swap and crash-dump protections. Guaranteed memory erasure is not claimed.

Responses use `application/octet-stream`, attachment disposition, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. A conservative ASCII filename projection replaces every character outside letters, digits, dot, underscore, space and hyphen with underscore; unsafe empty/dot names fall back to `evidence.bin`. Original metadata and AAD remain unchanged. Unicode/quotes/separators/bidi/control characters never enter the disposition. Verification also uses no-store and existing security headers.

## Audit and transaction semantics

Additive V5 creates `evidence_read_event` and a narrowly scoped locking function. V1–V4 are unchanged. Runtime gets SELECT/INSERT on the new table and EXECUTE on the fixed-search-path authorization function; no identity/membership UPDATE and no history UPDATE/DELETE grants. Acquisitions, content metadata, ingestion state, ingestion audit and initial custody are never changed by reads.

Every service attempt has a random attempt ID correlating its operation, actor, target IDs, outcomes and database timestamps. Denied target IDs intentionally lack resource foreign keys. Authenticated authorization denials persist without throwing inside the transaction, so denial events survive the eventual 404. No REQUIRES_NEW transaction or suspended business connection is used. Audit inserts join an active short transaction or run sequentially in their own transaction after it finishes. Filesystem access and delivery hold no database connection.

Observation and release-authorization audit failures prevent success and plaintext release. AUTHORIZED records an allowed attempt, not completed cryptography or a download. RELEASE_AUTHORIZED records permission to begin server writing. SERVER_WRITE_COMPLETED means only that the synchronous servlet write/flush returned; it does not prove recipient receipt. A disconnect may be observed as DELIVERY_FAILED, but downstream buffering/disconnects can remain invisible. A crash may leave an attempt without a terminal event. There is no fabricated completion or automatic retry that might duplicate a claimed outcome.

If terminal audit persistence fails after bytes were written, rollback of network delivery is impossible. Emit the fixed operational alert `Evidence delivery outcome audit persistence failed`; retain the pre-release events and make no persistent success claim. Monitoring must alert on this condition and attempts without terminal outcomes. Required pre-release database failures emit `Evidence read audit or database operation failed` and fail closed. No plaintext, raw keys, request bodies, credentials or exception diagnostics are included in these application alerts.

The security handlers audit syntactically valid evidence-route authentication/CSRF/filter rejections as HTTP_REJECTED with a null actor, without trusting supplied credentials. Malformed paths/UUIDs, application input validation and unrelated routes are outside this audit hook. Rejection-audit failure preserves denial and emits a fixed alert. Existing ingestion/case denial behavior is retained.

## Security guarantees and remaining work

Reads preserve acquisition facts, original encrypted objects and custody. Verification is time-specific and depends on trusted host execution, database baselines and retained keys. Privileged database rewriting and host compromise remain outside independent tamper-detection guarantees. Authorization is checked immediately before release authorization; revocation cannot recall bytes already authorized or delivered. One configured external key remains supported; historical-key registry, KMS/HSM, rotation and recovery are future work. Missing keys/objects cannot be reconstructed by verification.

Single-instance storage, backups, Windows ACL/reparse/durability assumptions and deployment obligations from Phase 1B.1 remain. There is no independent audit checkpoint, durable delivery receipt, audit browsing API, continuous background verifier, evidence quarantine/rebaselining, large-file delivery, transfer or report workflow.

## Verification coverage

The PostgreSQL/real HTTP suite retains all 66 baseline cases and adds retrieval/verification regressions covering exact bytes, headers, analyst permissions, ADMIN/AUDITOR/no-membership denials, cross-case isolation, inactive identities, revoked grants, STAGING/FAILED, GCM ciphertext/tag corruption, invalid format/truncation, missing objects/metadata, wrong/unavailable keys, independently constructed digest mismatch, safe filename projection, CSRF/authentication rejection auditing, append-only privileges, required audit failure, reauthorization after storage reading, ambient transactions, bounded concurrent download/verification with a two-connection pool, failed delivery and unavailable terminal auditing. Captured logs are checked for generated credentials/keys. Tests use synthetic evidence only.

Final verification on 2026-11-05: Windows-host Maven Wrapper `clean verify` completed with BUILD SUCCESS in 2 minutes 12 seconds using `C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot`, `D:\MavenRepository`, Docker Desktop engine 29.9.2 and PostgreSQL 17.11 Testcontainers. Docker Desktop storage was confirmed at `D:\DockerDesktopWSL`. Maven ran on the host because the sandbox identity cannot clean the runtime-account-only test directories; no storage ACL protections were weakened. Docker Desktop was started after the initial unavailable-engine attempt. Ryuk remained disabled, with no Docker socket mounted into a build container.

| Suite | Passed | Failures/errors/skips |
| --- | ---: | ---: |
| Existing MVC security | 4 | 0 |
| Existing cryptography | 8 | 0 |
| Existing private storage | 7 | 0 |
| PostgreSQL/HTTP integration (47 baseline + 23 new) | 70 | 0 |
| Total (66 baseline + 23 new) | 89 | 0 |

All baseline tests remain. The original populated-V3 upgrade regression still explicitly tests V4, then additionally builds a real encrypted READY object before applying V5 and downloads/verifies it afterward. Stored V1–V4 checksums, acquisition facts, initial custody and ciphertext remain unchanged. The normal clean database applies V1–V5 and validates successfully. Test reset and current-version expectations were updated for the additive audit table/migration.

The final audit rollback cases cover actual PostgreSQL INSERT privilege loss during reading and a separately injected failure at RELEASE_AUTHORIZED after VERIFIED was inserted; neither releases plaintext, and the final transaction leaves neither observation nor release event. Concurrent operations pass with the two-connection pool and admission remains held through response delivery. Required-audit, denial/filter-audit and post-write audit failures produce fixed alerts without fallback access or fabricated completion.

`git diff --check` passed. Candidate scans found no apparent private keys or recognized token literals and no tracked/unignored `.env`, encrypted objects, key stores or build binaries. The completed verification log contains no matching BCrypt hashes, Basic Authorization values or private-key material; captured-output assertions also check generated credentials/keys and the existing synthetic plaintext failure marker. These are scoped checks, not exhaustive secret detection. All evidence fixtures and keys are synthetic and generated at runtime. No plaintext temporary files are created by these operations. Expected failure-injection alerts and the pre-existing non-failing Mockito dynamic-agent/deprecation warnings remain in output.

Phase 1B.2 is ready for final security review under the limitations documented above. HEAD remains `3342f4e`; no commit or push was performed.

## Changed-file inventory

Created:

- `docs/phase-1b-2.md`
- `src/main/java/io/github/secureevidence/vault/evidence/EvidenceReadAudit.java`
- `src/main/java/io/github/secureevidence/vault/evidence/EvidenceReadService.java`
- `src/main/resources/db/migration/V5__evidence_read_audit.sql`

Modified:

- `PLANS.md`
- `README.md`
- `docs/architecture.md`
- `docs/security-model.md`
- `docs/chain-of-custody.md`
- `src/main/java/io/github/secureevidence/vault/config/SecurityConfiguration.java`
- `src/main/java/io/github/secureevidence/vault/evidence/EvidenceController.java`
- `src/main/java/io/github/secureevidence/vault/evidence/EvidenceCrypto.java`
- `src/main/resources/application.yml`
- `src/test/java/io/github/secureevidence/vault/EvidenceVaultApplicationIT.java`

No dependency changes or generated artifacts are included. `target/`, synthetic test objects and the local `phase-1b-2-verification.log` remain ignored.

## Final-review correction: initial identity reload

The initial `identities.current()` policy reload now executes inside the existing read database-failure handler. Connection acquisition and database failures therefore produce HTTP 503 and the fixed alert `Evidence read audit or database operation failed`, without exception diagnostics or sensitive values. The catch types remain unchanged; authentication/authorization exceptions and unrelated programming errors are not newly caught. Policy reload still precedes the first audit transaction, admission, storage access and decryption. No nested transaction or additional production connection acquisition is introduced.

`initialReadPolicyReloadPoolExhaustionFailsClosed` adds two parameterized cases, download and verification. A spy on `IdentityService.current()` allows real HTTP Basic authentication to finish, then temporarily holds both connections from the real runtime pool while calling the real reload. Its existing three-second connection timeout produces an actual `CannotGetJdbcConnectionException`; no synthetic database exception or sleeping worker is used. Connections close in try-with-resources and the spy resets in finally. HTTP calls have a fifteen-second deadline. Direct authenticated service calls also check HTTP status semantics and that a supplied download delivery callback is never invoked.

Both cases assert HTTP 503, the fixed alert, no attachment/plaintext or verification success, no storage/crypto calls, unchanged acquisition/content/ingestion/custody/acquisition-audit/read-audit records and ciphertext, and successful subsequent download/verification. Generated credentials and keys must not appear in the response or captured logs. This deterministically tests actual post-authentication pool exhaustion at the policy-reload boundary; it does not simulate a network outage or database process crash.

Final correction verification on 2026-11-05: Java 21.0.13 Windows-host Maven Wrapper `clean verify`, using `D:\MavenRepository` and PostgreSQL 17.11 Testcontainers, completed with BUILD SUCCESS in 2 minutes 24 seconds. All previous 89 cases remain and both new cases passed: 4 MVC security, 8 cryptography, 7 private-storage and 72 integration cases, **91 total**, zero failures/errors/skips. Clean V1-V5 migrations and the populated V3-to-V4-to-V5 compatibility test validated successfully. Existing authentication/authorization and ambient-transaction regressions remain green. No migration, dependency, crypto format or unrelated functionality changed in this correction.

`git diff --check` passed with line-ending warnings only. Nothing is staged. Scoped tracked/unignored candidate scans found no apparent private keys, recognized token literals, evidence objects, plaintext evidence or generated build artifacts; the correction log scan found no BCrypt hashes, Basic Authorization values or private-key material. `phase-1b-2-review-fix-verification.log`, `target/` and synthetic test objects remain ignored. Existing trusted-host/deployment/key-management limitations remain unchanged. No commit or push was performed.
