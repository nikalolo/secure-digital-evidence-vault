# Evidence metadata discovery

This slice adds read-only acquisition metadata listing and details to baseline `945334f` (141 passing tests). It never reads ciphertext, decrypts bytes, verifies integrity, changes custody, or edits acquisition records. New metadata-access audit observations are appended separately from existing histories. There is no reporting, frontend, search, metadata-edit or custody feature added here.

## Endpoints and response fields

Both routes require existing HTTP Basic authentication and return JSON with `Cache-Control: no-store` and existing security headers. GET requests do not require a CSRF token; existing POST workflows retain CSRF protection.

| Route | Response |
| --- | --- |
| `GET /api/cases/{caseId}/evidence?limit=50&cursor=...` | `{ "items": [metadata], "nextCursor": "..." }`; nextCursor is null when the query found no further row. |
| `GET /api/cases/{caseId}/evidence/{evidenceId}` | One metadata object. |

Every metadata object has exactly these fields:

| Field | Meaning |
| --- | --- |
| `id` | Public evidence UUID. |
| `originalFilename` | Original acquisition display name, returned as JSON data. Treat it as untrusted display text, never a path or executable markup. |
| `receivedAt` | Immutable database acquisition timestamp, serialized as a UTC instant. |
| `submittedBy` | Public submitter identity UUID; no username, password hash or account details. |
| `byteCount` | Acquired plaintext size in bytes. |
| `sha256` | Immutable acquisition SHA-256, lowercase hexadecimal. |
| `status` | `READY`: logical publication status, not a new integrity observation. |

SQL projects only these acquisition fields and a READY literal into explicit DTO records. No filesystem path, storage UUID, key identifier, key material, nonce, request/idempotency identifier, authentication data, internal audit ID or content representation is selected or exposed. Neither service nor controller has a storage/cryptography dependency. READY metadata remains discoverable if ciphertext later goes missing or becomes invalid; only the existing download/verification workflows make byte-integrity observations.

## Permissions and hidden states

Metadata uses the established case-metadata role compatibility, including AUDITOR membership. Permission to inspect metadata does not grant byte access or transfer authority.

| Active global role | Required active responsibility in this case | Metadata |
| --- | --- | --- |
| INVESTIGATOR | MANAGER or INVESTIGATOR | List and detail. |
| ANALYST | ANALYST | List and detail. |
| AUDITOR | AUDITOR | List and detail; download/verification remain forbidden. |
| ADMIN | None qualifies, including an old MANAGER membership | Denied. |

Missing/revoked membership, incompatible global role/responsibility and cross-case access fail closed. Authentication reloads the identity on every invocation; the database helper checks the current identity and membership again under SHARE locks. It locks identity first, then the actor's case membership, and authorizes exclusively from rows returned by those locking queries. Missing rows cannot be supplied by a later EXISTS snapshot. Locks remain held through metadata selection and audit commit. Concurrent single-row policy revocation either precedes policy evaluation or waits for that commit. The existing privileged multi-row maintenance/quiescence contract in [the membership concurrency report](membership-authorization-concurrency.md) also applies.

Lists contain only evidence whose ingestion row is READY. STAGING, FAILED and absent ingestion rows are omitted. Details for these states return the same 404 as unknown evidence. Case ID and evidence ID are both bound in the detail query; an identifier from another case cannot retrieve metadata. No workflow failure diagnostics or unpublished acquisition facts are returned, even to authorized managers. The original case-list endpoint is unchanged by this slice.

## Bounded keyset pagination

`limit` defaults to 50 and must be 1 through 100. The query requests at most limit+1 rows to determine continuation, returns at most limit items, and supplies nextCursor only when another matching row was observed. There is no silent first-100 truncation or unbounded total-count query.

Ordering is ascending `(received_at, id)` using PostgreSQL UUID order. The UUID breaks timestamp ties. Subsequent pages use strict tuple comparison greater than the last returned position; they do not use OFFSET. V8 adds `(case_id, received_at, id)` to support the case-scoped ordered scan; ingestion joins use their existing primary key. A detail lookup uses the evidence primary key. Empty authorized cases return an empty items array and null nextCursor.

Cursors are versioned URL-safe unpadded Base64 containing only the public case UUID, last acquisition timestamp and public evidence UUID. They are positions, not credentials or authorization grants, and need no secret/signing key. Every request independently authorizes its case; the cursor cannot select another case. Input is bounded to 200 characters, with canonical encoding, version, UUID, case binding, timestamp range and PostgreSQL microsecond precision validated before querying evidence. Invalid values return 400 for an authorized case. Clients should treat returned cursors as opaque and reuse them unchanged; changing the page size within bounds is supported.

Each page is a live database view, not a transaction snapshot spanning requests. Immutable ordering prevents repeats from offset shifts, but newly acquired/published evidence can appear on a later page only if its tuple is after the cursor. A STAGING acquisition published behind an already-used cursor, or a privileged backdated insert, requires a new scan to discover. An end cursor is not a permanent completeness or forensic-export claim. Concurrent revocation denies subsequent pages; committed release authorization cannot recall metadata already returned. Rate limiting, total audit retention and stable cross-request export snapshots remain operational/future concerns.

## Errors and audit semantics

| HTTP status | Meaning |
| --- | --- |
| 200 | Authorized page (possibly empty) or READY detail, with committed metadata audit. |
| 400 | Malformed UUID/query binding, invalid limit or cursor. No parser/SQL diagnostics or rejected values are returned/logged. |
| 401 | Missing/invalid credentials or disabled identity at HTTP authentication. |
| 404 | Inaccessible/unknown case, invalid role/membership, unknown/cross-case evidence, or unpublished evidence. |
| 503 | Required database, policy-lock or audit operation unavailable/failed. No metadata success response is released. |

`EvidenceMetadataService` rejects ambient transactions using NEVER. One ten-second explicit transaction acquires policy locks, queries a bounded projection, and inserts one `evidence_metadata_event`. It returns service denial/error decisions only after the audit transaction commits; no REQUIRES_NEW or suspended connection is introduced. The existing two-connection pool remains sufficient. Database/audit failure rolls back the attempt and emits only `Evidence metadata database or audit operation failed` before returning 503. Lost commit acknowledgment may produce 503 even if its audit committed; metadata GET retries are read-only but create another access observation.

The new append-only runtime table records random event ID, authenticated actor UUID, requested case/evidence UUIDs, LIST/DETAIL operation, ALLOWED/DENIED/NOT_FOUND/INVALID outcome, bounded returned row count and database time. Target resource IDs lack foreign keys so denied/nonexistent IDs can be audited without an existence requirement. Successful responses require audit commit. No filename, digest, cursor or evidence content is copied into audit rows. Existing acquisition, ingestion, byte-read, security and custody histories remain unchanged.

Deliberately deferred coverage: HTTP authentication/filter failures, malformed UUID/integer binding rejected before service entry, initial identity reload rejection and invalid null IDs supplied directly to the service do not create metadata events. They do not release metadata. This keeps the existing narrowly scoped byte-route filter-audit hook unchanged; broader identity/filter monitoring remains pending. Service-evaluated pagination errors and authenticated authorization denials are audited. Runtime credentials/application execution and database owners remain trusted; append-only grants do not provide independent tamper evidence against an owner.

## Additive migration and validation

V8 adds only the ordered evidence index, metadata event table and narrow `lock_evidence_metadata_authorization(uuid,uuid)` function. Runtime receives SELECT/INSERT on the new audit table and EXECUTE on the helper. It receives no new acquisition/custody/identity/membership mutations or history UPDATE/DELETE/TRUNCATE grants. The helper is owned by the migration role, SECURITY DEFINER, qualified/static SQL, fixed `pg_catalog,vault` search path and PUBLIC execution revoked. A new helper is needed because existing byte-read authorization intentionally excludes AUDITOR; existing functions and V1-V7 are unchanged.

Integration coverage includes all four allowed responsibilities; ADMIN with/without an old membership; case isolation, missing/revoked/inactive/incompatible policy; READY-only visibility; exact public JSON fields; 105 equal-timestamp records across default/max pages; empty/invalid/cross-case cursors; no storage/crypto interactions; preserved acquisition/custody/security/read histories and ciphertext; continued acceptance/download/verification; required audit failure/recovery; real PostgreSQL policy-lock waits; direct-service guards; restricted database privileges; and populated V7-to-V8 upgrade with old checksums/acquisition/custody/ciphertext preserved. Synthetic pagination fixtures publish database rows through actual state/audit/custody constraints without ciphertext, deliberately confirming metadata independence from byte access. A separate real ingestion fixture verifies unchanged ciphertext and subsequent workflows.

## Verification and file inventory

On 2026-11-08, Windows-host Maven Wrapper `clean verify` completed with BUILD SUCCESS in **3 minutes 13 seconds**, using Java 21.0.13 with `JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot`, `MAVEN_USER_HOME=D:\MavenRepository`, `-Dmaven.repo.local=D:\MavenRepository`, Docker Desktop and PostgreSQL 17.11 Testcontainers. **172 tests passed: all previous 141 plus 31 new integration cases; zero failures, errors or skips.** Totals: 4 MVC security, 8 cryptography, 7 storage, 5 custody unit, 148 integration. An earlier focused run passed all 31 new cases plus the populated-upgrade regression. The final full run includes explicit AUDITOR download/verification denial after metadata access. No previous test was removed or weakened; version assertions and the disposable provisioning fixture's audit-table truncation were updated for V8.

Clean V1-V8 migration/validation and populated V7-to-V8 upgrade passed, preserving V1-V7 checksums, legacy acquisition/custody/ciphertext and retrieval. Existing ingestion, verification, transfer, membership-race, rollback and small-pool tests remain passing. New metadata policy-lock tests observe actual privileged UPDATEs blocked until the metadata/audit transaction completes. Required audit failure returns 503 without metadata or changes to protected records and recovers after restoring the original INSERT grant. No new dependencies or old migration edits were introduced.

`git diff --check` and scoped candidate/log scans passed; V1-V7 match their committed Git blobs. Candidate files contain no apparent credential/token/private-key literals or evidence files; this is a scoped pattern scan, not an exhaustive secret-detection guarantee. Generated objects and local compile/verification logs remain ignored, and nothing is staged. No persistent database was reset, and no commit or push was performed. **READY FOR SECURITY REVIEW** under the documented permissions, audit boundaries and live-pagination limitations.

Created: `docs/evidence-metadata-discovery.md`, `src/main/java/io/github/secureevidence/vault/evidence/EvidenceMetadataController.java`, `src/main/java/io/github/secureevidence/vault/evidence/EvidenceMetadataService.java`, `src/main/resources/db/migration/V8__evidence_metadata_discovery.sql`.

Modified: `PLANS.md`, `README.md`, `docs/security-model.md`, `src/main/java/io/github/secureevidence/vault/config/SecurityConfiguration.java`, `src/test/java/io/github/secureevidence/vault/EvidenceVaultApplicationIT.java`.
