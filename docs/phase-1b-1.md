# Phase 1B.1: authenticated evidence ingestion

This historical slice implemented acquisition only. Download, metadata browsing,
verification, custody transfers and browser workflows were added afterward; see
the [current README](../README.md). The protocol and limitations below still
apply, subject to later additive migrations. Dated verification counts describe
their original checkpoints, not a fresh run.

## API and acquisition policy

`POST /api/cases/{caseId}/evidence`, with `Content-Type: application/octet-stream`, carries the original bytes directly. Required headers: `X-Evidence-Filename`, `Idempotency-Key` (a client-generated UUID), HTTP Basic credentials, and the existing `X-CSRF-TOKEN` obtained from `/api/auth/csrf` with its session cookie. Multipart remains disabled, preventing servlet multipart plaintext spooling. Bytes are never executed, interpreted, extracted, previewed or logged.

Only an active INVESTIGATOR with active MANAGER or INVESTIGATOR responsibility for that case may ingest. ADMIN, ANALYST and AUDITOR have no bypass. Unknown and inaccessible cases both return 404. Service-level checks run before body receipt, during reservation, and at finalization. The final check holds shared locks on identity/membership until commit: concurrent privileged revocation either precedes finalization and denies it or waits for it. A narrow SECURITY DEFINER function acquires these locks without runtime UPDATE grants on identities/memberships. It has typed parameters, qualified tables, fixed search path and no PUBLIC execution grant.

Filename validation rejects blank, over-200-Java-character, control-character (including NUL), slash, backslash, colon, dot and dot-dot names with 400. Valid names are retained exactly, never used as paths. Empty bodies return 400; oversize returns 413. Default maximum is 10 MiB, configurable 1 byte–16 MiB. Default admission is two concurrent acquisitions, configurable 1–8; excess requests return 503 before body reading. Admission covers buffering, hashing, encryption, read-back and persistence. Memory copies/JCE buffers exist; budget several times the file bound per admitted request. Configure proxy deadlines, header/body limits, rate limits, disk quotas and monitoring. Slow clients can occupy admitted slots. JVM/swap/crash-dump erasure is not guaranteed.

201 returns evidence ID, case ID, submitter ID, original filename, database-generated receipt timestamp, original byte count and lowercase SHA-256. It exposes no key, nonce, storage identifier or private path. Receipt time is recorded after bounded body receipt, at reservation; it is not a claimed collection time. External collection/provenance claims are not accepted yet. SHA-256 measures acquired bytes, not independent source authenticity. Identical files can be separate acquisitions without deduplication or cross-case disclosures.

Retry UUIDs are scoped to submitter. An authorized replay of READY with identical case, filename, byte count and hash returns the original acquisition (201), without another encryption/custody/success event. Different parameters or existing STAGING/FAILED return 409. A new attempt after failure requires a new UUID. Same-actor/retry reservations serialize. Different UUIDs intentionally create separate acquisitions.

## Persistence protocol

Flyway V3 adds immutable `evidence` acquisition facts and one immutable `evidence_content` representation (storage UUID, format 1, key ID, nonce). Runtime receives SELECT/INSERT only. Only ingestion `state` and the one-way `object_created` ownership flag have column-scoped UPDATE grants. Its trigger restricts STAGING -> READY or FAILED, requires a matching terminal audit event, and requires initial custody plus object ownership for READY. Terminal states cannot change. `evidence_event` and `initial_custody` are append-only under runtime credentials; event case/actor/evidence attribution references the acquisition tuple. V1/V2 are unchanged.

Final security review correction: V4 adds a BEFORE INSERT trigger requiring state STAGING and object_created=false, including explicit inserts made with runtime credentials. It changes no existing records or V1-V3 migrations. V3's UPDATE guards and required custody/audit checks remain in force.

1. Authenticate/authorize, validate metadata and receive at most limit+1 plaintext bytes in bounded memory. Aborted bodies create no plaintext file or reservation.
2. In a short transaction, reauthorize, reserve immutable acquisition/content/nonce, and insert STAGING with its event. Create no file until this transaction returns committed.
3. Hash plaintext with Java SHA-256 and encrypt with AES/GCM/NoPadding. Exclusively create `<opaque-UUID>.ev1` in private storage. Before writing bytes, commit the one-way object ownership flag in a short transaction. Complete writes, force the file, close, read back, authenticate GCM and compare the acquisition digest. No database connection is held during ciphertext writes.
4. In another short transaction, reauthorize under row locks, insert submitting-investigator initial custody, append READY audit, and transition to READY. Only after commit returns issue 201. Publication, custody and success audit roll back together.

Publication is logical through committed READY, without rename. Partial encrypted objects use their reserved names but cannot become available. Storage is outside all web roots; no file-serving route exists. Database connections are not held during body receipt or file writes. The service rejects ambient transactions with NEVER. Denials leave explicit business transactions before the existing synchronous denial recorder runs, preserving the two-connection-pool safeguard. They use EVIDENCE_INGEST_DENIED security events; failed denial auditing leaves access denied with a fixed alert. Authentication/filter/validation audit limitations from Phase 1A remain.

Ciphertext reads capture file size exactly once, validate that snapshot against the caller's memory bound, and allocate only the validated size. Premature EOF rejects truncation. A fixed one-byte EOF probe rejects growth without another size query or size-based allocation. This validates the bytes read, not perpetual filesystem stability: subsequent tampering remains subject to the existing time-specific GCM/digest verification guarantees.

## Version 1 encryption encoding

External AES key material must decode to exactly 32 bytes. Each operation uses SecureRandom 12-byte nonce and a 128-bit GCM tag. Disk layout: four bytes `45 56 00 01` (EV, version 1), twelve nonce bytes, JCE ciphertext followed by its sixteen-byte tag. Total length is plaintext length + 32. Length, header and nonce are checked before decryption; tag and plaintext digest are validated before any internal plaintext result is returned.

AAD uses DataOutputStream big-endian encoding: int format version; then int UTF-8 byte length and bytes for each of evidence UUID, case UUID, submitter UUID, original filename, receipt Instant.toString(), lowercase SHA-256, storage UUID and key ID, in that order; then long original byte count and twelve nonce bytes. UUID.toString() supplies canonical UUIDs. Receipt time is read back at PostgreSQL precision before AAD generation. Changing these acquisition facts invalidates authentication.

Every committed attempt reserves `(key_id, nonce)` uniquely, including FAILED. A key-scoped advisory lock enforces at most 1,000,000 reservations per key ID across restarts. At this budget the 96-bit random collision probability is approximately 6.3e-18; committed collisions are rejected before encryption. Fresh retries generate fresh random nonces. This is probabilistic generation with persisted uniqueness, not a deterministic global allocator. Never alias identical key material under different IDs, share a key across independent databases, or resume encryption with an old key after restoring an older database: use a fresh key first. Database/configuration trust remains essential.

## Storage and development configuration

Normal startup fails if key configuration is absent/malformed, storage is absent, its permissions cannot be verified, or another cooperating writer holds the directory lock. Offline identity provisioning does not instantiate evidence components and does not need evidence keys.

| Variable | Meaning |
| --- | --- |
| VAULT_EVIDENCE_STORAGE | Absolute pre-created private local directory outside web roots |
| VAULT_EVIDENCE_KEY_ID | Stable nonsecret `[A-Za-z0-9_-]{1,64}` identifier |
| VAULT_EVIDENCE_KEY_BASE64 | Base64 encoding of exactly 32 random bytes |
| VAULT_EVIDENCE_MAX_BYTES | Optional default 10485760 |
| VAULT_EVIDENCE_CONCURRENT_UPLOADS | Optional default 2 |

Generate a development key in a trusted launching PowerShell session without displaying or writing it:

```powershell
$keyBytes = [byte[]]::new(32)
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($keyBytes) } finally { $rng.Dispose() }
$env:VAULT_EVIDENCE_KEY_BASE64 = [Convert]::ToBase64String($keyBytes)
[Array]::Clear($keyBytes, 0, $keyBytes.Length)
$env:VAULT_EVIDENCE_KEY_ID = 'dev-version-1'
$env:VAULT_EVIDENCE_STORAGE = Read-Host 'Absolute path to the pre-provisioned private storage directory'
```

Do not regenerate a different key under the same ID while retaining objects. Preserve required keys through protected secret storage and backups. Remove the environment secret after stopping the service. Tests generate ephemeral keys at runtime; examples contain no key material.

Provision the directory under the runtime account. POSIX requires mode 0700; objects are created 0600. Windows requires a protected inheritable ACL allowing only the runtime user and optionally NT AUTHORITY\SYSTEM and BUILTIN\Administrators. Other ALLOW principals are rejected. Built-in ACL-name checks currently assume English Windows names; localized deployment compatibility requires review. Protect parent directories against rename/reparse manipulation. Startup rejects symlink components; object opens do not follow links. Same-account processes, privileged host operators, junction/reparse races and host compromise remain within the trusted-host boundary. Use a dedicated local filesystem and service account; unsupported permission views fail closed.

One active environment key is supported. There is no KMS/HSM, historical-key registry, rotation command or automated key recovery. Retain old keys; operational rotation needs the later reviewed key-provider/retrieval extension. Metadata is not encrypted in PostgreSQL; file sizes/access patterns remain visible. Process and privileged host operators can access keys/plaintext.

## Recovery and durability guarantees

Support exactly one application instance and authoritative storage directory per database. FileLock excludes cooperating processes using that directory; it does not permit a second server using a different directory with the same database. Ingestion remains unavailable until startup reconciliation completes. No recovery worker races live uploads.

On known failure, a short transaction locks STAGING, appends FAILED and changes state. Only after that transaction succeeds may its ciphertext be removed. Database/audit failure retains STAGING/ciphertext for restart. Cleanup failure retains FAILED and logs a fixed alert; restart retries cleanup. Ambiguous final commit outcomes are checked: READY is never failed or deleted. Ambiguous reservation commit leaves at most an unfilled STAGING record.

Restart under the writer lock transitions all abandoned STAGING to FAILED with RECOVERY events and removes ciphertext for attempts with persisted ownership. Missing, partial and complete owned objects are treated alike; none is automatically promoted. FAILED cleanup retries idempotently. Unresolved STAGING or owned-object cleanup failure prevents startup. Recovery events name the original submitting identity and explicitly label server RECOVERY, without claiming the investigator initiated it. READY originals/acquisition facts are never rewritten or deleted.

Exclusive-creation collisions never claim ownership or delete the pre-existing object. A crash in the narrow window between empty-file creation and ownership-flag commit leaves an unowned empty artifact: metadata becomes FAILED, but automatic cleanup preserves that artifact for operator inspection. Unknown/unowned files, including mismatched restores, are never blindly removed. This conservative leak trades automatic cleanup in an ambiguous window for preserving a potentially unrelated original; reconcile such objects manually against protected backups and metadata. Once ownership is committed, interrupted writes are safe to clean automatically.

FileChannel.force(true) runs on all platforms; directory fsync runs additionally on POSIX. Windows lacks portable directory fsync here. Tests model process interruption states and injected database/filesystem failures, not sudden power loss, controller caches, filesystem corruption or remote mounts. There is no unconditional power-loss durability guarantee. Use reliable local storage, coordinated protected DB/ciphertext/key backups and restore drills. Missing READY objects after infrastructure loss require investigation, never silent replacement or rebaselining. An old database restore requires a fresh encryption key for subsequent acquisitions to prevent nonce reservation rollback.

GCM, hashes and runtime append-only grants do not independently detect a database owner rewriting trusted baselines or a compromised host forging observations. Independent checkpoints and stronger operational/key controls remain later work.

## Verification

Run Windows-host `.\mvnw.cmd clean verify` with Java 21 and Docker Desktop.
An optional local Maven cache may be selected separately. PostgreSQL Testcontainers
use separate runtime/migration roles and generated credentials/keys. Ryuk remains
disabled; no container mounts the Docker socket.

Final verification on 2026-11-05 completed with BUILD SUCCESS in 2 minutes 47 seconds, Java 21.0.13, Spring Boot 4.1.2, Maven cache D:\MavenRepository, PostgreSQL 17.11 and Docker Desktop engine 29.9.2. Docker Desktop's CustomWslDistroDir was verified as D:\DockerDesktopWSL. Maven ran on the Windows host, outside the sandbox because its alternate Windows identity is incompatible with the runtime-account-only storage ACL. The initial sandbox storage test failed with AccessDenied; no ACL checks were weakened. The host verification passed.

| Suite | Passed | Failed/errors/skipped |
| --- | ---: | ---: |
| Existing MVC security tests | 4 | 0 |
| New cryptography tests (including 3 invalid-key parameter cases) | 8 | 0 |
| New private-storage tests | 2 | 0 |
| PostgreSQL/real HTTP integration (22 existing + 16 new) | 38 | 0 |
| Total | 52 | 0 |

All 26 accepted baseline tests remain and passed. The only baseline test adaptations are expecting migration V3, supplying generated evidence configuration, and including new FK-related tables in the existing disposable-database provisioning reset. No prior tests were removed or skipped.

New unit/storage cases:

- `sha256MatchesIndependentKnownVector`: standard SHA-256 vector for original plaintext.
- `roundTripAndTamperingRejectBeforeReturningPlaintext`: round-trip, header/nonce/ciphertext/tag modifications, truncation and wrong key.
- `authenticatedMetadataCannotBeSubstituted`: case and original filename bound by AAD.
- `nonceAndStorageIdentifiersAreFreshAndDefensivelyCopied`: 1,000 fresh samples and defensive nonce copies; this is a regression check, not a proof of random uniqueness.
- `rejectsMissingMalformedOrInvalidIdentifierConfiguration`: three missing/malformed/wrong-length key cases, absent/invalid IDs and safe exception text.
- `missingKeyFailsBeanStartupWithoutEchoingInput`: fail-closed bean startup.
- `exclusiveCreationAndWriterLockPreventReplacement`: exclusive object creation, bounded reads and one-writer lock/reopen.
- `missingStorageFailsClosed`: absent directory/configuration rejection.

New PostgreSQL/real HTTP cases:

- `authorizedIngestionPersistsHashCiphertextCustodyAndAudit`: authorized upload, acquisition metadata, stored ciphertext round-trip, custody/audit attribution, idempotent replay, mismatched replay and separate identical-file acquisition.
- `uploadRequiresAuthenticationCsrfAndCaseScopedInvestigatorGrant`: unauthenticated/CSRF rejection, ADMIN/ANALYST/AUDITOR isolation, two-case IDOR and nonexistent-case denial with persisted events.
- `rejectsMaliciousFilenamesEmptyAndOversizedBodies`: traversal/drive/control/NUL/blank/long names, empty and oversized bytes, no acquisition persistence.
- `filesystemFailureNeverPublishesAndCleansEncryptedPartialObject`: injected post-write failure leaves FAILED, one failure event, no custody and no owned object.
- `readyAuditFailureRollsBackPublicationAndInitialCustody`: successful-publication audit failure rolls back READY/custody and cleans the failed object.
- `reservationAuditDatabaseFailureLeavesNoMetadataOrObjects`: real PostgreSQL INSERT privilege failure rolls back acquisition reservation.
- `revocationDuringStorageWriteBlocksFinalizationAndRecordsDenial`: membership revoked after persistence, before final authorization; no publication, correctly recorded denial.
- `startupRecoveryFailsInterruptedAttemptsWithoutTouchingReadyObjects`: absent/partial/complete interrupted objects fail safely, recovery attribution, READY object preservation and startup-only guard.
- `runtimeCannotRewriteAcquisitionCipherMetadataAuditOrTerminalState`: database privileges/transition guard and persisted nonce uniqueness.
- `storageCollisionCannotDeleteOrOverwriteAnExistingObject`: forced UUID collision preserves pre-existing bytes through failure and recovery.
- `unavailableFailureAuditRetainsStagingAndCiphertextUntilRecovery`: failure audit unavailable after write; preserve STAGING/ciphertext, then reconcile when persistence works.
- `keyReservationBudgetExhaustionFailsBeforeCreatingEvidence`: injected exhausted budget rejects before acquisition/object creation.
- `abortedBodyIsNotPersistedAndReleasesAdmissionCapacity`: disconnected-body failures release permits and preserve no metadata; subsequent upload succeeds.
- `ambiguousFinalCommitPreservesReadyObjectAndCanBeReplayed`: commit actually succeeds, then synthetic acknowledgement failure; 503, preserved READY/ciphertext and safe original-result replay.
- `concurrentAdmissionRejectsExcessCallBeforeReadingItsBody`: latch-controlled concurrency limit, excess body never read, admitted acquisition completes.
- `evidenceServiceRejectsUnauthenticatedAndAmbientTransactionalCalls`: direct-service identity boundary and NEVER transaction guard.

Expected fixed failure alerts and the original deliberate PostgreSQL audit-permission errors appear in verification output. Mockito's pre-existing dynamic-agent warning remains non-failing. There is also a compiler deprecation warning for the existing Spring HTTP 413 enum spelling used by the new service; it does not change the response code. No dependencies were added.

`git diff --check` passed. A heuristic secret-pattern scan of tracked/unignored candidates found no apparent private keys or recognized token literals; tests generate credentials and encryption keys at runtime. Tracked-file checks found no .env, key stores, ciphertext, JARs or class files. Build/test objects and the verification log are ignored; ciphertext format suffix and writer-lock files are now ignored as an additional guard. This is a scoped check, not a claim of exhaustive secret detection. HEAD remains 3ffb665; nothing was committed or pushed.

## Complete changed-file inventory

Created:

- docs/phase-1b-1.md
- src/main/java/io/github/secureevidence/vault/evidence/Evidence.java
- src/main/java/io/github/secureevidence/vault/evidence/EvidenceContent.java
- src/main/java/io/github/secureevidence/vault/evidence/EvidenceController.java
- src/main/java/io/github/secureevidence/vault/evidence/EvidenceCrypto.java
- src/main/java/io/github/secureevidence/vault/evidence/EvidenceIngestionService.java
- src/main/java/io/github/secureevidence/vault/evidence/PrivateEvidenceStorage.java
- src/main/resources/db/migration/V3__evidence_ingestion.sql
- src/main/resources/db/migration/V4__enforce_ingestion_initial_state.sql
- src/test/java/io/github/secureevidence/vault/PrivateTestDirectory.java
- src/test/java/io/github/secureevidence/vault/evidence/EvidenceCryptoTests.java
- src/test/java/io/github/secureevidence/vault/evidence/PrivateEvidenceStorageTests.java

Modified:

- .env.example
- .gitignore
- PLANS.md
- README.md
- docs/architecture.md
- docs/chain-of-custody.md
- docs/phase-1a.md
- docs/security-model.md
- src/main/java/io/github/secureevidence/vault/cases/ApiExceptionHandler.java
- src/main/java/io/github/secureevidence/vault/config/SecurityConfiguration.java
- src/main/resources/application.yml
- src/test/java/io/github/secureevidence/vault/EvidenceVaultApplicationIT.java

The ignored local phase-1b-verification.log and target/ contain generated verification artifacts and synthetic test content only; they are not source changes or commit candidates.

## Final security review regression coverage

The accepted 52-test checkpoint above is historical. The follow-up corrections retain its tests and add these focused cases:

| Test | Additional cases and purpose |
| --- | --- |
| changingFileAfterSizeSnapshotIsRejectedWithBoundedAllocation | 2: grow a real object to 1 MiB or truncate it immediately before the first channel read; verify rejection, bounded buffers and exactly one size query |
| oversizedSnapshotIsRejectedBeforeAnyRead | 1: Long.MAX_VALUE snapshot cannot trigger allocation/read |
| regularFileCannotBeUsedAsStorageDirectory | 1: reject a file configured as the storage directory |
| symbolicLinkPathsAndObjectsAreRejected | 1: root/ancestor-link rejection and no-follow object access; native fixtures on POSIX, controlled metadata/channel failures on this Windows host |
| runtimeInsertGuardRejectsTerminalAndPreOwnedStates | 5: READY/FAILED with either ownership flag and STAGING with ownership=true are rejected under runtime credentials; default insertion remains unowned STAGING |
| v4UpgradePreservesExistingV3AcquisitionCustodyAndAudit | 1: isolated populated V3 database upgrades only V4; old migration checksums, acquisition facts, READY, custody and audit remain unchanged; runtime INSERT guard applies and old STAGING can still transition to FAILED with its required event |
| unauthenticatedUploadWithValidCsrfStateIsRejected | 1: valid cookie/token without credentials returns 401, with no acquisition |
| concurrentSameKeyRetryConflictsWhileStagingThenReplaysOneAcquisition | 1: latch-controlled overlapping same-actor/key requests produce one acquisition/object/custody/READY event; active retry gets 409 and later replay returns original ID |
| partialCiphertextWriteFailureCleansOnlyFailedObjectAndPreservesReady | 1: persist ownership, write only seven ciphertext bytes and fail; FAILED event and cleanup remain consistent, and READY bytes survive failure plus startup recovery; no plaintext marker or test secrets in captured logs |

The initial native Windows symlink fixture failed because the launching account lacks SeCreateSymbolicLinkPrivilege. Host privileges and production protections were not changed. Windows regression coverage uses controlled link metadata and a failing FileChannel open that verifies NOFOLLOW_LINKS; real symlink creation remains unexercised on this host. POSIX runs native symlink fixtures. No test is silently skipped for this limitation.

Remaining gaps: actual power-loss/controller-cache durability, adversarial native Windows reparse/junction races, separate injection of force/close failures, failed-object deletion permission failures, ownership-commit acknowledgement loss, and fully unavailable startup recovery auditing are not exercised by these added tests. Existing documented single-instance, trusted-host and key-management limitations remain. These additions test the two requested fixes and their nearest boundaries without adding new product workflows.

Files changed by the security-review follow-up (in addition to the complete Phase 1B.1 inventory above): created V4__enforce_ingestion_initial_state.sql; modified PrivateEvidenceStorage.java, PrivateEvidenceStorageTests.java, EvidenceVaultApplicationIT.java, README.md, PLANS.md and this report. The local phase-1b-fixes-unit.log and phase-1b-fixes-verification.log are ignored verification output.

Final follow-up verification on 2026-11-05: Windows-host Maven Wrapper clean verify completed with BUILD SUCCESS in 3 minutes 13 seconds using Java 21.0.13, Spring Boot 4.1.2, D:\MavenRepository and PostgreSQL 17.11 Testcontainers. Docker Desktop storage remains D:\DockerDesktopWSL. No socket was mounted into a build container; Maven ran on the host and Ryuk remained disabled.

| Final suite | Passed | Failures/errors/skips |
| --- | ---: | ---: |
| MVC security | 4 | 0 |
| Cryptography | 8 | 0 |
| Private storage (2 previous + 5 additional cases) | 7 | 0 |
| PostgreSQL/real HTTP (38 previous + 9 additional cases) | 47 | 0 |
| Total (52 previous + 14 additional cases) | 66 | 0 |

Every additional case in the regression table above passed. Clean V1-V4 migration and populated V3-to-V4 upgrade both passed Flyway validation. The upgrade test confirmed old V1-V3 stored checksums unchanged. V1/V2 also match Git HEAD, and the unchanged V3 file retains SHA-256 267597A68701FC0B4E30533197ADC2075EC09B55D602F7135DB6DF522B833682 from before these corrections. Restricted-role tests rejected all five terminal/pre-owned INSERT combinations. Existing and added successful-ingestion/failure tests confirm legitimate READY/FAILED transitions with required custody/audit, including byte-for-byte READY preservation through partial-write cleanup and recovery.

Git candidate and log checks found no apparent private keys, recognized token literals, logged BCrypt hashes, Basic Authorization headers, or the unique synthetic plaintext failure marker. Captured-log assertions also passed for generated evidence keys, login credentials and hashes. No tracked .env, evidence objects, logs, key stores or generated binaries were found; verification output and test fixtures remain ignored. This is a scoped check rather than exhaustive secret detection. git diff --check passed; HEAD remains 3ffb665. No commit or push was performed. The two final-review findings are corrected; Phase 1B.1 is ready for commit review under the documented operational assumptions and remaining test gaps.
