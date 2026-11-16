# Architecture

## Status and scope

Phase 1C adds the [custody workflow](phase-1c.md) within this modular monolith. V6 provides current-state projections, immutable local sequences, and restricted database functions that serialize transitions and policy locks with required audit in one transaction. No evidence storage/cryptographic format or earlier migration changes are made. Transfers described as future work elsewhere below are now implemented within that phase's explicit scope.

The [read protocol](phase-1b-2.md) uses bounded synchronous plaintext delivery
after GCM/SHA-256 verification and committed release authorization, separate
server write outcomes, V5 append-only observations and case permissions.
Reads do not change acquisition or custody.

The [acquisition protocol](phase-1b-1.md) implements bounded plaintext memory,
immutable reservation, exclusive ciphertext creation/read-back, logical READY
publication and startup-only recovery. Initial custody and success audit commit
with READY.

This document describes the backend MVP. Identity/case management, acquisition,
retrieval/verification, custody transfers, and READY metadata discovery are
implemented. The React interface integrates these through verification; custody
remains a disconnected preview. Reporting is future work. Deployment assumes one
application instance and one authoritative storage directory per database for one
organization. Multi-tenancy, distributed storage and high availability are excluded.

The modular monolith uses Java 21, Spring Boot 4.1.2, Spring Security, Maven
Wrapper, PostgreSQL, Flyway, Docker Compose, JUnit 6 and Testcontainers. Flyway
owns migrations V1–V8. Identity, case and evidence services primarily use
parameterized JdbcTemplate, PostgreSQL functions and explicit Spring transactions.
JPA remains a configured dependency, not the primary persistence model.

## Modules and dependencies

| Module | Responsibilities |
| --- | --- |
| Identity and access | Authentication integration, stable actor identities, roles, authorization policy. |
| Cases | InvestigationCase, CaseMembership, creation, discovery and scoped grants. |
| Evidence | Acquisition, immutable originals, metadata discovery, storage lifecycle, retrieval and integrity verification. |
| Custody | Initial responsibility and accepted transfers; append-only custody history. |
| Audit | Attributed security and operational events; later chain verification and independent checkpoints. |
| Reporting (future) | Authorized read models and exports; no implementation exists. |

HTTP adapters invoke application use cases. Application services enforce authorization and coordinate domain rules, persistence, storage, cryptography, and audit recording. Domain rules must not depend on HTTP or filesystem details. Use focused interfaces for external boundaries, not an interface for every class.

Modules expose explicit operations and do not directly mutate one another's tables. Shared PostgreSQL transactions may coordinate evidence, initial custody, and audit records. No message broker, event sourcing framework, or microservice deployment is required.

## Core domain model

| Concept | Meaning and invariants |
| --- | --- |
| User / Principal | Stable identity retained for historical attribution after deactivation. |
| InvestigationCase | Investigation identity and lifecycle. Minimal creation and access exist in Phase 1. |
| CaseMembership | Explicit case-scoped permissions; global roles alone do not grant case access. |
| Evidence | Unique acquisition identity, fixed case association, submitter, server receipt time, original plaintext SHA-256 and byte count. |
| EvidenceContent | One original per evidence item initially; opaque storage ID, encryption format/key version, nonce, and storage readiness state. |
| EvidenceAnnotation (future) | Attributed additions or corrections preserving previous statements; not implemented. |
| CustodyEvent | Append-only responsibility history with an evidence-local sequence. |
| CustodyTransfer | Pending request and terminal outcome; responsibility changes only on acceptance. |
| IntegrityVerification | Immutable observation of a specific content object at a specific time. |
| AuditEvent | Actor, action, target, outcome, server time, correlation ID, and necessary bounded context. |

These are domain concepts, not a requirement to generate one class or table for
each. Database constraints reinforce identifiers, associations, uniqueness, and
lifecycle rules. Acquisition facts cannot be edited through application operations.
General correction statements and attributed collection-provenance workflows are
future work; they must append statements without rewriting existing facts.
Identical bytes submitted separately remain distinct evidence acquisitions;
there is no global deduplication in Phase 1.

Collection-time/provenance inputs are not implemented. Future claims must remain
separate from server receipt time and independently verified facts. Sequence
numbers establish custody ordering; timestamps alone are insufficient.

## Storage and acquisition protocol

PostgreSQL stores metadata and histories. A dedicated filesystem directory stores encrypted evidence, outside the web root, using server-generated opaque names. Client filenames are display metadata only. The application must prevent traversal, symlink following, replacement of existing originals, and execution or automatic preview of evidence.

Database and filesystem operations are not one atomic transaction. The implemented protocol is:

1. Authenticate, authorize, validate metadata, and buffer the bounded raw plaintext body in memory; calculate SHA-256.
2. Reauthorize and reserve immutable acquisition/content metadata, actor-scoped retry UUID and per-key unique nonce in a short `STAGING` transaction.
3. Exclusively create the opaque encrypted object, persist its ownership flag, write AES-GCM ciphertext, force the file, and authenticate/read back its digest. No database connection is held during file writes.
4. Recheck authorization under shared policy locks. Commit initial custody, success audit and `READY` together before acknowledging acquisition. Publication is logical; no rename occurs.
5. Known failures become `FAILED` with audit before owned ciphertext cleanup. Startup-only reconciliation handles abandoned attempts under the writer lock. Unknown/unowned objects are retained for operator review; READY originals are never deleted by recovery.

Only `READY` content may be retrieved. An exact authorized READY retry returns
the original acquisition; changed parameters or STAGING/FAILED return 409.
Different retry UUIDs intentionally create separate acquisitions. See
[the acquisition report](phase-1b-1.md) for nonce limits, ownership ambiguity,
startup recovery and Windows directory-fsync limitations.

## Retrieval and verification

Authorize every metadata, history, retrieval, verification, and reporting operation against its resource. Decrypt and validate the authentication tag and plaintext digest before releasing evidence bytes. Phase 1 uses a strict file-size and concurrency bound that permits verification in bounded memory; no plaintext temporary file or unauthenticated streaming response is allowed. Larger-file authenticated delivery requires a separately reviewed design.

Return evidence as a download, without inline execution or shared caching. Record download authorization before releasing bytes; record server write completion or failure separately. Server completion does not prove client receipt. If required pre-release audit persistence fails, do not initiate evidence release. A failed terminal audit after writing emits a fixed alert; already released bytes cannot be recalled. See Phase 1B.2 for exact observation/error semantics and crash/transport limitations.

Persist verification outcomes separately from ingestion state: `VERIFIED`, `MISMATCH`, `MISSING`, `AUTHENTICATION_FAILED`, or `ERROR`. A successful check is a time-specific observation, not a permanent guarantee. Failed validation blocks that retrieval and preserves the original and diagnostic history; it never silently replaces content or updates the baseline hash.

## Persistence, history, and operations

Use separate migration and runtime database credentials. Runtime privileges prohibit update/delete of acquisition facts and historical custody, verification, and audit records; mutable workflow state uses separate constrained operations or tables. These controls do not restrain a database owner or compromised privileged host.

Case creation and membership grants commit their state changes and required
success audit together. Acquisition publication commits READY, initial custody,
and success audit together. Each custody command commits its decision, required
audit and any state/history changes in one explicit transaction; denial/conflict
statuses become HTTP errors only after that transaction commits. Metadata reads
likewise commit their service decision and access audit in one transaction,
including service-evaluated denials and pagination errors.

Case denials are caught after the business transaction rolls back and releases
its connection, then recorded by `DenialRecorder` in a separate transaction.
The ingestion wrapper also records authorization denials after leaving its
explicit transaction blocks, or outside a transaction for an early denial.
Known ingestion failures separately attempt to commit a FAILED transition and
failure event together for an attempt still in STAGING; READY evidence is preserved.

Read authorization, integrity observations and pre-release auditing use short
explicit transactions. Delivery outcomes are recorded separately after the write
attempt, and matching HTTP filter rejections use their own audit transaction.
These paths do not provide universal rejection/failure audit coverage. Required
audit failures block protected success; failed denial auditing preserves denial
and emits a fixed alert. Operational logs supplement, but do not replace, audit.

Backups must preserve a recoverable relationship among database state, ciphertext objects, and key versions. Restore drills verify availability and hashes. Production deployment assumptions and attacker-specific limitations are defined in [security-model.md](security-model.md); custody rules are defined in [chain-of-custody.md](chain-of-custody.md).

## Decisions still required

- Authentication and initial identity/membership provisioning are selected for Phase 1A in [phase-1a.md](phase-1a.md); production identity lifecycle and operational hardening remain open.
- Upload/read bounds and concurrency are implemented; deployment quotas and rate limits remain open.
- Logical publication and startup reconciliation are implemented; platform durability and restore drills require operational validation.
- Versioned encryption, canonical authenticated metadata and per-key nonce budgets are implemented in [Phase 1B.1](phase-1b-1.md).
- Production key provider, rotation/recovery procedure, and backup custody.
- Audit checkpoint destination and independent verification authority for stronger database-attack detection.
- Retention, legal hold, account departure, and exceptional custody reassignment policy.

Resolve each prerequisite before implementing its dependent workflow; do not silently substitute weaker behavior.
