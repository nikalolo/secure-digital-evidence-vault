# Development Plan

## Status and working rule

CI final-review corrections verified on 2026-11-08: Gitleaks receives `--log-opts=--all --full-history --diff-merges=separate` as one argument. All 23 automation tests passed (previous 11, eleven new mocked Gitleaks workflow tests and one real temporary-repository merge regression), zero skips. The focused real regression passed separately: the old command missed a generated merge-resolution-only token removed from the worktree; the corrected command detected it with exit 1, attributed it to the merge, redacted all output and passed all three flags to Git as confirmed by private trace. The current worktree scan passed and project HEAD/refs were preserved. Mocked gates cover clean scans, either phase's findings/status/execution errors/missing/malformed/non-list reports, zero-exit findings, shallow rejection, required redaction/options/config handling and safe exception/summary output. Project Gitleaks history/worktree scans, actionlint and whitespace checks passed. The initial alternate-identity Git read and concurrent Windows executable-lock failures were corrected through explicit reviewed-path trust for read-only state checks and sequential reruns. No application, Java tests, Maven, dependency-scanner or workflow configuration changed in this correction; previous 172/172 Java and 147-dependency results remain the applicable baseline without redundant reruns. Only scripts/ci/checks.py, scripts/ci/test_checks.py, docs/ci-security.md and PLANS.md changed for these findings. No staging, commit, push, deployment, project-history rewrite or remote repository creation. READY TO COMMIT; first hosted Linux/Actions execution and repository required-check configuration remain pending.

CI/security automation slice: preserve the 914641d application baseline and V1-V8. Add Ubuntu Java 21 full Maven verification with mandatory unit/integration report gates, resolved test-inclusive CycloneDX/OSV dependency scanning, full-history/worktree Gitleaks CLI scanning, SHA-pinned actions, checksum-pinned downloads, safe summaries and weekly dependency/action maintenance. Retain strict storage permissions and no-socket-mount Testcontainers policy; require Docker rather than skip tests. Local verification and GitHub-hosted confirmation are separate acceptance evidence. See [CI design, local execution and limitations](docs/ci-security.md). No deployment, credentials, commit, push or remote repository creation is included.

Local CI acceptance on 2026-11-08: Windows-host Java 21.0.13 Wrapper clean verify with D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed all 172 tests (24 unit/MVC, 148 integration), zero failures/errors/skips, in 4m 19s. Eleven automation regression tests and actionlint 1.7.12 passed. OSV 2.7.0 scanned all 147 resolved Maven dependencies including test scope with no findings; Gitleaks 8.30.1 passed full-history and source scans. Actual negative smoke checks confirmed vulnerable-package detection, synthetic-token detection, nonzero exits and secret redaction. Raw diagnostics stay ignored and are never uploaded. No existing Java tests, production classes or V1-V8 migrations changed. READY FOR REVIEW, with Linux/Actions execution, caching, fork permissions, summaries/artifacts and repository required-check setup still awaiting hosted confirmation.

Evidence metadata discovery from `945334f` verified on 2026-11-08: Java 21.0.13 Windows-host Maven Wrapper clean verify with JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot, D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed in 3 minutes 13 seconds. **172 tests passed** (all previous 141 plus 31 new PostgreSQL cases), zero failures/errors/skips: 24 unit/MVC and 148 integration. READY-only case-scoped GET list/detail endpoints use explicit public acquisition DTOs without storage/crypto access. Active role-compatible INVESTIGATOR (MANAGER/INVESTIGATOR), ANALYST and AUDITOR members may read metadata; ADMIN remains excluded and AUDITOR still cannot download/verify. UUID-tied acquisition ordering, default 50/max 100, bounded case-bound cursor and explicit nextCursor traverse beyond 100 without silent truncation. Identity -> membership SHARE locks protect the policy through one short metadata/audit transaction; NEVER guard and required audit failure remain fail closed. Additive V8 supplies the case/order index, narrow hardened helper and separate append-only metadata audit; V1-V7 match committed blobs and clean/populated migration/checksum checks passed. Tests cover role/case isolation, pagination/ties/invalid input, inactive/revoked policy, unpublished states, exact fields, immutable facts/histories/ciphertext, subsequent workflows, audit failure/recovery, policy-lock waits and database restrictions. Pages are live views; pre-service/filter audit coverage is explicitly deferred. git diff --check and scoped candidate/log scans passed, generated artifacts/logs ignored, nothing staged. See docs/evidence-metadata-discovery.md for full API, limits and nine-file inventory. READY FOR SECURITY REVIEW; no reporting, frontend, custody changes, commit, push or persistent database reset.

V7 final snapshot concurrency correction verified on 2026-11-08: Java 21.0.13 Windows-host Maven Wrapper clean verify with JAVA_HOME=C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot, D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed in 5 minutes 14 seconds. **141 tests passed** (all previous 137 plus four new regressions), zero failures/errors/skips: 24 unit/MVC and 117 integration. Authorization now uses exclusively identity rows returned by the UUID-ordered SHARE-lock query and the membership row returned by SELECT INTO/FOUND; no later EXISTS snapshot can authorize an unlocked row. Missing-target and newly appearing-manager schedules fail closed, fresh attempts and existing-policy grants succeed, and a missing actor is denied. All previous lock-through-commit, revocation, rollback, two-connection-pool, custody, ingestion and retrieval checks passed. Case advisory -> ordered identities -> actor membership ordering, SECURITY DEFINER hardening, runtime privileges and transaction boundaries are unchanged. Clean/populated migrations validate and V1-V6 match committed Git blobs. Before editing uncommitted V7, local inventory found no Docker database containers/volumes, project .env or DB configuration; known V7 uses were disposable tests. External deployments retaining earlier V7 need an additive migration. git diff --check and scoped candidate/log scans passed; generated output/logs ignored, nothing staged, no persistent database reset, commit or push. See docs/membership-authorization-concurrency.md for deterministic SQL-barrier details, local migration-safety scope and limitations. READY TO COMMIT under the documented operator contract.

Membership authorization concurrency correction from `26c529d` verified on 2026-11-08: Java 21.0.13 Windows-host Maven Wrapper clean verify with D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed in 5 minutes 14 seconds. **137 tests passed** (all previous 122 plus 15 new PostgreSQL regressions), zero failures/errors/skips: 24 unit/MVC and 113 integration. V1-V6 unchanged; additive V7 provides a read/lock-only SECURITY DEFINER helper because runtime lacks PostgreSQL's required UPDATE privilege for row locking. The existing single grant transaction acquires the case advisory lock, actor/target identity SHARE locks in UUID order, then the actor membership SHARE lock; locked policy remains valid through grant/audit commit. NEVER guard and audit-after-rollback denial flow retained. Both commit orders pass for six policy changes; rollback, restricted privileges, clean/populated migration validation, preserved old checksums and two-connection-pool concurrency pass. Existing custody, ingestion and retrieval regressions pass. git diff --check and scoped candidate/log scans passed; generated output/logs ignored and nothing staged. See docs/membership-authorization-concurrency.md for operator locking contract, limitations and seven-file inventory. Ready for security review; no persistent database reset, policy-edit API, commit or push.

Phase 1C final-review fixes: retained evidence -> actor -> requester locking and evaluate expiry with PostgreSQL wall-clock time only after all policy locks. Added a deferred database publication/attribution constraint and validate V5 backfill sources before creating V6 custody records. Local Docker inventory contained no persistent evidence database/container/volume, no .env or DB environment configuration was present, and known V6 applications were disposable Testcontainers runs; corrected uncommitted V6, leaving V1-V5 unchanged. Added four restricted-role commit/immediate cases and a blocked-acceptance deadline case, plus invalid-backfill assertions in the populated upgrade regression. Java 21.0.13 Windows-host Maven clean verify with D:\MavenRepository, Docker Desktop and PostgreSQL 17.11 Testcontainers passed on 2026-11-06 in 2 minutes 58 seconds: all previous 117 plus 5 new cases, 122 total, zero failures/errors/skips. Clean and populated migrations, invalid direct-write rejection, atomicity, concurrency, authorization and retrieval passed. git diff --check and scoped candidate/log checks passed; nothing staged. Ready to commit under documented assumptions; no commit/push or persistent database reset. See docs/phase-1c.md for local migration-safety scope and unchanged limitations.

Phase 1C implemented: additive V6 custody projections, immutable sequenced history and restricted database transition functions; two-party transfer, explicit 24-hour expiry, versioned idempotency, policy locks and atomic audit. Case-scoped commands/history never touch encrypted content. Java 21 Windows-host Maven clean verify with D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed on 2026-11-05 in 2 minutes 56 seconds: all previous 91 plus 26 new cases, 117 total, zero failures/errors/skips. Clean V1-V6 and populated upgrades validate; V1-V5 remain unchanged. Fixed a test-helper compilation error and isolated an existing concurrent read test's browser/CSRF sessions after observing pre-service 403; no security controls weakened. git diff --check and scoped candidate/log scans passed, nothing staged. See docs/phase-1c.md for complete safeguards, limitations and file inventory. Ready for final security review; no commit/push.

Phase 1B.2 final-review correction: moved the initial identity reload inside the existing read database-failure handler, preserving security exception semantics and transaction boundaries. Added download/verification regressions that exhaust the real two-connection pool only after authentication at the policy-reload boundary; checked 503, fixed alert, no delivery/decryption, unchanged records/ciphertext, and recovery. Java 21.0.13 Windows-host Maven clean verify with D:\MavenRepository and PostgreSQL 17.11 Testcontainers passed on 2026-11-05 in 2 minutes 24 seconds: all previous 89 tests plus both new cases, 91 total, zero failures/errors/skips. Clean V1-V5 and populated upgrade validation passed; no migrations or dependencies changed. git diff --check and scoped candidate/log scans passed; nothing staged, no commit or push. The tests force real connection timeouts at the identity boundary; network outages/process crashes are not separately simulated. See docs/phase-1b-2.md for details.

Phase 1B.2 builds on committed baseline `3342f4e` (66 passing tests). Implement authorized download and independent verification using existing V1 crypto/AAD, bounded private storage reads, identity/membership policy, explicit JDBC transactions and NEVER service guards. Add V5 append-only read observations and shared-lock authorization without expanding runtime mutation privileges. Hold read admission through synchronous delivery, persist release authorization before bytes, distinguish server write observations from recipient receipt, and test failures/concurrency with real PostgreSQL. See [Phase 1B.2](docs/phase-1b-2.md). No transfer, reporting, frontend, commit or push is included. Historical checkpoints below describe earlier phases.

Phase 1B.2 verification on 2026-11-05: Java 21 Windows-host Maven clean verify completed with BUILD SUCCESS in 2 minutes 12 seconds using D:\MavenRepository and PostgreSQL Testcontainers. All 89 tests passed (66 baseline plus 23 new), zero failures/errors/skips. Clean V1–V5 and populated V3-to-V4-to-V5 upgrades validated; V1–V4 checksums and pre-V5 READY ciphertext/acquisition/custody remained unchanged and readable. Required audit rollback, authorization revocation, cryptographic failures and bounded concurrent reads passed. No dependencies or old migrations changed. git diff --check and scoped candidate/log checks passed. Ready for final security review; no commit/push.

Final security review corrections: preserve V1-V3, add V4 INSERT-only ingestion guard, and read each ciphertext through one validated size snapshot plus a bounded EOF probe. Add deterministic growth/truncation tests and restricted-role clean/upgrade migration coverage. Also exercise same-key concurrent retries, authentication with valid CSRF, partial writes and rejected storage paths without extending Phase 1B.1 scope.

Final security review fixes verified on 2026-11-05: Windows-host Maven clean verify completed with BUILD SUCCESS in 3 minutes 13 seconds, Java 21.0.13 and D:\MavenRepository. All 66 tests passed (all previous 52 plus 14 focused regressions), with zero failures/errors/skips. V4 applied cleanly and upgraded a populated V3 database without changing old migration checksums, acquisition facts, READY, initial custody or audit. Runtime INSERT invariants, legitimate transitions, bounded growth/truncation reads, concurrent retries, valid-CSRF unauthenticated denial, partial-write cleanup and READY-object preservation passed. Windows native symlink creation lacks host privilege; controlled metadata/no-follow rejection coverage passed and the native gap is documented. No V1-V3 changes, dependencies, Phase 1B.2 work, commit or push.

Phase 1B.1 implementation plan: bounded raw-body ingestion (no multipart/plaintext disk spooling), investigator plus explicit case grant, immutable acquisition and content records, actor-scoped retry UUID, database-reserved unique random nonces, externally configured AES-256-GCM, exclusive encrypted object creation, and logical publication via STAGING -> READY. A single-process storage lock permits startup reconciliation of interrupted STAGING attempts to FAILED. READY, initial custody and ingestion audit commit together. Existing Phase 1A controls and tests remain required. Exact protocol and operational limits are documented in docs/phase-1b-1.md. No download or transfer API is included.

Phase 1B.1 verification on 2026-11-05: Windows-host clean verify succeeded in 2 minutes 47 seconds. All 52 tests passed (all 26 baseline tests plus 26 new cases), zero failures/errors/skips. The 16 new PostgreSQL cases cover ingestion/security, filesystem/database/audit failures, abandoned staging, collision preservation, lost final-commit acknowledgement, nonce constraints/budget and resource admission. The 10 new unit/storage cases cover SHA-256, GCM/tamper/AAD, configuration, nonce generation and exclusive private storage. Implementation and documentation remain uncommitted for Phase 1B.1 review; do not continue to Phase 1B.2 without review.

Phase 0 and Phase 1A are accepted and committed through `3ffb665`, with 26 baseline tests. Phase 1B.1 adds evidence acquisition and initial custody, pending review without commit. Retrieval and subsequent workflows remain planned. See [Phase 1A](docs/phase-1a.md) and [Phase 1B.1](docs/phase-1b-1.md).

Deliver small complete vertical slices. For each slice, inspect the specification, resolve prerequisite decisions, implement, test failure paths, review, and summarize actual results. Commit only when authorized. Security tests and documentation evolve with each slice, not only in a final hardening phase.

## Phase 0 — Foundation and design prerequisites

Establish the build and execution foundation when implementation is authorized:

- Select compatible Java 21+, Spring Boot, Spring Security, Maven, and PostgreSQL versions.
- Bootstrap the application and Docker development infrastructure.
- Configure Flyway migrations with separate runtime and migration database privileges.
- Configure Boot-managed JUnit 6 and PostgreSQL Testcontainers. Run focused security tests in Maven's test phase and database/application integration tests in the verify phase using Failsafe. Full verification requires Docker; do not silently skip unavailable integration tests.
- Establish early CI including secret/dependency checks (still pending).
- Establish external secret configuration and safe placeholder examples.
- Resolve Phase 1 authentication and initial identity/case-membership provisioning.
- Specify encryption encoding, authenticated metadata, nonce policy, and key-version lookup.
- Select filesystem durability behavior, reconciliation rules, and upload/memory/concurrency limits.

Deliverable: a buildable foundation with database migration and integration-test execution evidence. This is infrastructure preparation, not the first useful product slice.

Historical foundation checkpoint on 2026-11-04 (superseded by the accepted, fully verified Phase 0 baseline): Windows Maven Wrapper 3.9.11 ran with Java 21.0.13, using `D:\MavenRepository` for the wrapper distribution and dependency cache. `compile test` and `package` succeeded; each test run passed four security tests with zero failures, errors, or skips. Both test source files compiled. Compose configuration validation passed with temporary generated credentials. Mockito emitted a non-failing dynamic-agent warning. The five PostgreSQL integration tests were not executed: Docker Desktop's Linux engine was unavailable and its host disk location on D: could not be verified. No Docker images were downloaded. Full `verify` and Phase 0 database acceptance remain pending; no domain functionality is authorized by this status update.

## Phase 1A ? identity and case authorization slice

Decisions: database-backed HTTP Basic, BCrypt cost 12, retained CSRF protection, offline operator provisioning without registration, and active role-compatible case memberships. ADMIN has no automatic case access. Investigation creators receive initial management responsibility; only explicit investigator/managers can delegate case membership. Use existing DataSource/Spring transactions and parameterized JDBC; preserve the foundation infrastructure. Flyway V2 grants specific runtime privileges and adds append-only security events for case mutations and authorization denials. Details, TLS requirements, provisioning instructions, and known limits are in [docs/phase-1a.md](docs/phase-1a.md).

Security review correction: replace the case service's implicit outer transactions with explicit transaction templates and a NEVER entry guard. Authorization denials carry bounded audit context out of the completed business transaction before the separate recorder runs. Successful mutation audits remain in their business transaction. Add a deterministic concurrent-denial test with a two-connection pool, and reject U+0000 in title/description at both HTTP and service boundaries with no rejected-value logging. These corrections do not add Phase 1B functionality.

Acceptance: retain all nine baseline tests; verify real authentication, disabled accounts, SQL-filtered lists, at least two isolated cases, manager-only assignment, database constraints, CSRF, audit rollback, direct-service denial, and offline provisioning. Run complete Windows-host `clean verify` before reporting completion. Evidence ingestion, encryption, transfers, and reporting are explicitly deferred until review.

Phase 1A verification on 2026-11-04: Windows-host Maven Wrapper `clean verify` completed with BUILD SUCCESS (1 minute 31 seconds). All 20 tests passed: 4 original MVC tests and 16 PostgreSQL integration tests, including 5 original and 11 new tests; zero failures, errors, or skips. Java 21.0.13 and D:\MavenRepository were used. Docker's host WSL storage was verified on D:\DockerDesktopWSL; no container mounted the Docker socket. See the Phase 1A report for individual coverage, limitations, and the complete changed-file list. Implementation remains uncommitted for review; the evidence-ingestion slice is not started.

Security review fixes verified on 2026-11-04: complete Windows-host `clean verify` succeeded in 1 minute 35 seconds with Java 21.0.13 and D:\MavenRepository. All 26 tests passed (4 MVC + 22 PostgreSQL integration), including all prior 20 tests and six new regression cases; zero failures, errors, or skips. The two-connection concurrent-denial schedule completed with both audit events recorded, a legitimate request completing, and zero new connection-acquisition timeouts. API and service NUL validation, absence of rejected-value logging/persistence, and the ambient-transaction guard passed. No Phase 1B work, dependency additions, commit, or push was performed.

## Phase 1 — Acquire, retrieve, and verify evidence in an authorized case

Goal: an authenticated investigator can ingest one file into an assigned case, retrieve exactly the acquired bytes, and inspect a recorded integrity check and attributable history.

### Minimum complete scope

- Minimum authentication through Spring Security. If local credentials are selected, use adaptive password hashing, safe provisioning, and tested session/credential handling.
- Stable principal identity, roles, InvestigationCase creation, and CaseMembership. Support at least two cases and distinct principals in tests to exercise isolation.
- Deny-by-default resource authorization for metadata, upload, retrieval, verification, and history. Administrative role alone grants no evidence access.
- Evidence and EvidenceContent with immutable acquisition facts and one original content object per acquisition.
- Bounded uploads, validated metadata, opaque generated storage names, no public storage serving, no evidence execution, and no accidental plaintext upload spooling.
- Plaintext SHA-256 during acquisition and AES-GCM encrypted staging/storage with externally provisioned, versioned keys.
- Recoverable PENDING / AVAILABLE / FAILED ingestion, idempotent retries, durable finalization, and stale-attempt reconciliation as specified in docs/architecture.md.
- Initial custody assigned to the submitting investigator on successful acquisition.
- Append-only acquisition, custody, verification, and audit records under runtime database privileges.
- Atomic metadata, initial custody, and ingestion audit commit before acquisition is acknowledged.
- Authorized retrieval with authentication-tag and digest validation before any evidence bytes are released. Strict file-size and concurrency limits permit bounded-memory verification.
- An explicit verification operation that records VERIFIED, MISMATCH, MISSING, AUTHENTICATION_FAILED, or ERROR without changing the original digest.
- Download authorization and server completion/failure records; no assertion that server completion proves recipient receipt.
- Flyway schema migrations, focused unit tests, and real PostgreSQL integration/security tests with Testcontainers.

### Acceptance evidence

Tests must exercise:

- Successful upload, persisted acquisition hash, byte-for-byte download, and recorded verification.
- Unauthenticated requests and cross-case attempts against all protected operations, including lists and histories.
- Malicious filenames, traversal attempts, oversized/aborted uploads, resource-limit enforcement, and refusal to overwrite originals.
- Tampered/truncated ciphertext, missing content, unavailable/wrong keys, and preserved verification failure records.
- No evidence bytes released after failed authentication or digest checks.
- Append-only protections for acquisition facts and historical records using runtime credentials.
- Audit-write failure: protected mutation/release does not succeed without its required event.
- Crash/failure injection around staging, file publication, and database commit, with safe reconciliation.
- Duplicate/concurrent upload retries and authorization revocation before final acquisition commit.
- Absence of plaintext durable staging and secrets/evidence content in captured logs.

Deliverable: a demonstrated end-to-end workflow with documented test results and limits. Phase 1 trusts the application host and database baseline; it does not claim independent detection of privileged database rewriting.

Out of scope: full custody transfers, hash chaining/checkpoints, rich user-management interfaces, reporting, large-file streaming, deduplication, and deletion.

## Phase 2 — Accepted custody transfers

Implement requests, recipient acceptance, rejection, cancellation, immutable history, and case-scoped eligibility according to docs/chain-of-custody.md. Resolve exceptional reassignment policy before enabling it.

Acceptance tests cover simultaneous requests, accept/cancel races, stale versions, replay, membership changes, and atomic history/projection/audit updates. Accessing evidence must not transfer custody.

Deliverable: exactly one accountable custodian, changed only through an authorized committed transfer.

## Phase 3 — Case lifecycle and attributed corrections

Add case lifecycle transitions, membership administration, attributed annotations/corrections, and a combined timeline that distinguishes custody from access and verification.

Define allowed operations for each case status and handle custodian departure without erasing attribution. Do not move evidence between cases by editing its acquisition association. Any future cross-case linkage requires an explicit policy.

Deliverable: tested case workflows that preserve acquisition facts and authorization boundaries.

## Phase 4 — Independently checked audit history

Specify canonical versioned event serialization, chain scope, concurrency ordering, sequence numbers, chain hashes, and an independently protected checkpoint location/verification authority.

Test modifications, full-chain recomputation, tail deletion, rollback, and concurrent append behavior. Distinguish what local chain verification detects from what comparison with a trusted external checkpoint detects. Document the uncheckpointed exposure window and compromised-host limitations.

Deliverable: demonstrated detection under an explicit threat model, not an absolute immutability claim. If an independent checkpoint mechanism is not deployed, report only local chain consistency.

## Phase 5 — Key lifecycle and operational recovery

Extend Phase 1 external key provisioning with production provider integration, rotation for new acquisitions, protected retention of old key versions, and controlled recovery.

Implement coordinated database/ciphertext/key recovery procedures and restore drills. Define retention, legal hold, recovery objectives, and any eventual deletion policy before implementing destructive workflows. Re-encryption, if needed, requires a reviewed new-representation protocol; no in-place replacement of original evidence.

Deliverable: demonstrated restore and key-version retrieval behavior with documented failure limits.

## Phase 6 — Authorized forensic reports

Export case information, acquisition hashes, time-specific integrity observations, custody history, and relevant audit records as JSON first. Add CSV with formula-injection handling or PDF only for a concrete requirement.

Enforce resource authorization and report auditability. Distinguish recorded claims from verified observations; exports do not establish source authenticity or legal admissibility.

Deliverable: tested, attributable reports with explicit provenance and verification limits.

## Phase 7 — Deployment review and portfolio evidence

Perform an additional adversarial review across access control, cryptography, file handling, transaction failures, logs, backups, and resource exhaustion. Security controls already required by earlier slices must not wait for this phase.

Finalize deployment configuration, TLS/proxy assumptions, operational monitoring, API documentation, architecture diagrams, demonstration workflow, and reproducible test instructions. Publish only claims backed by executed checks.

Deliverable: a professionally documented application with honest security guarantees and documented remaining risks.

## Specification references

- [Architecture and open decisions](docs/architecture.md)
- [Threat model and security assumptions](docs/security-model.md)
- [Custody semantics](docs/chain-of-custody.md)
