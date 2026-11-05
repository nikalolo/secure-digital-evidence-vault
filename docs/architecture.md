# Architecture

## Status and scope

Phase 1C adds the [custody workflow](phase-1c.md) within this modular monolith. V6 provides current-state projections, immutable local sequences, and restricted database functions that serialize transitions and policy locks with required audit in one transaction. No evidence storage/cryptographic format or earlier migration changes are made. Transfers described as future work elsewhere below are now implemented within that phase's explicit scope.

Phase 1B.2 now implements authorized retrieval and independent verification. Its [concrete read protocol](phase-1b-2.md) supersedes planned retrieval below: bounded synchronous plaintext delivery only after GCM/SHA-256 verification and committed release authorization, separate server write outcomes, V5 append-only read observations, and investigator/analyst case permissions. No read changes acquisition or custody. Earlier phase descriptions below are historical.

Phase 1B.1 implemented acquisition. Its [concrete protocol](phase-1b-1.md) supersedes the planned ingestion protocol below: bounded plaintext memory, immutable reservation, exclusive encrypted object creation with force/read-back, logical STAGING -> READY publication without rename, and startup-only STAGING -> FAILED recovery. Initial custody and success audit commit with READY.

This document specifies the overall architecture. Phase 1A implements identities, case metadata and membership; Phase 1B.1 implements evidence acquisition; Phase 1B.2 implements retrieval and verification. Transfers and reporting remain planned. The first deployment target is a single application instance for one organization. Multi-tenancy, distributed storage and high availability are outside the initial scope.

Use a modular monolith: Java 21, Spring Boot 4.1.2, Spring Security, Maven Wrapper, PostgreSQL, Flyway, Docker Compose, JUnit 6 and Testcontainers. Flyway owns versioned database migrations through V5. The foundation is preserved. Identity, case and evidence services use parameterized JDBC and Spring transactions. See the phase reports for implemented boundaries and limitations.

## Modules and dependencies

| Module | Responsibilities |
| --- | --- |
| Identity and access | Authentication integration, stable actor identities, roles, authorization policy. |
| Cases | InvestigationCase, CaseMembership, case lifecycle and scoped permissions. |
| Evidence | Acquisition, immutable originals, annotations, storage lifecycle, retrieval, integrity verification. |
| Custody | Initial responsibility and accepted transfers; append-only custody history. |
| Audit | Attributed security and operational events; later chain verification and independent checkpoints. |
| Reporting | Authorized read models and exports; never a separate route around access policy. |

HTTP adapters invoke application use cases. Application services enforce authorization and coordinate domain rules, persistence, storage, cryptography, and audit recording. Domain rules must not depend on HTTP or filesystem details. Use focused interfaces for external boundaries, not an interface for every class.

Modules expose explicit operations and do not directly mutate one another's tables. Shared PostgreSQL transactions may coordinate evidence, initial custody, and audit records. No message broker, event sourcing framework, or microservice deployment is required.

## Core domain model

| Concept | Meaning and invariants |
| --- | --- |
| User / Principal | Stable identity retained for historical attribution after deactivation. |
| InvestigationCase | Investigation identity and lifecycle. Minimal creation and access exist in Phase 1. |
| CaseMembership | Explicit case-scoped permissions; global roles alone do not grant case access. |
| Evidence | Unique acquisition identity, fixed case association, submitter, claimed provenance, server receipt time, original plaintext SHA-256 and byte count. |
| EvidenceContent | One original per evidence item initially; opaque storage ID, encryption format/key version, nonce, and storage readiness state. |
| EvidenceAnnotation | Attributed additions or corrections that preserve previous statements. |
| CustodyEvent | Append-only responsibility history with an evidence-local sequence. |
| CustodyTransfer | Pending request and terminal outcome; responsibility changes only on acceptance. |
| IntegrityVerification | Immutable observation of a specific content object at a specific time. |
| AuditEvent | Actor, action, target, outcome, server time, correlation ID, and necessary bounded context. |

These are domain concepts, not a requirement to generate one class or table for each. Database constraints reinforce identifiers, associations, uniqueness, and lifecycle rules. Acquisition facts cannot be edited through application operations. Corrections append new statements. Identical bytes submitted separately remain distinct evidence acquisitions; no global deduplication in Phase 1.

Record claimed collection time separately from server receipt time. A submitted provenance claim is not independently verified fact. Sequence numbers establish event ordering; timestamps alone are insufficient.

## Storage and acquisition protocol

PostgreSQL stores metadata and histories. A dedicated filesystem directory stores encrypted evidence, outside the web root, using server-generated opaque names. Client filenames are display metadata only. The application must prevent traversal, symlink following, replacement of existing originals, and execution or automatic preview of evidence.

Database and filesystem operations are not one atomic transaction. The first slice must implement and test this recoverable protocol:

1. Authenticate and authorize the actor for the case. Reserve an acquisition ID and idempotency key in a short database transaction with state `PENDING`.
2. Stream the bounded upload through plaintext SHA-256 calculation and authenticated encryption into an exclusively created encrypted staging object. Avoid long database transactions during upload.
3. Complete encryption, validate size and format metadata, and durably finalize the object under its unique immutable storage ID using the selected filesystem's supported atomic publication mechanism. Never overwrite an existing object.
4. In one database transaction, recheck authorization, record acquisition metadata, set `AVAILABLE`, and append initial custody and successful ingestion audit events. Only then acknowledge successful acquisition.
5. On failure, retain a recoverable `PENDING` or explicit `FAILED` state. A reconciler resolves stale attempts and finalized objects without available records. It must not delete any referenced original; cleanup uses explicit eligibility checks and a grace period.

Only `AVAILABLE` content may be retrieved. A retry with the same actor-scoped idempotency key returns the original result or an in-progress/conflict response, never a second acquisition. Concurrent retries must not write to the same staging object. Retrying an encryption attempt uses a fresh nonce. Exact filesystem durability behavior and reconciliation thresholds must be resolved and tested before Phase 1 acceptance.

## Retrieval and verification

Authorize every metadata, history, retrieval, verification, and reporting operation against its resource. Decrypt and validate the authentication tag and plaintext digest before releasing evidence bytes. Phase 1 uses a strict file-size and concurrency bound that permits verification in bounded memory; no plaintext temporary file or unauthenticated streaming response is allowed. Larger-file authenticated delivery requires a separately reviewed design.

Return evidence as a download, without inline execution or shared caching. Record download authorization before releasing bytes; record server write completion or failure separately. Server completion does not prove client receipt. If required pre-release audit persistence fails, do not initiate evidence release. A failed terminal audit after writing emits a fixed alert; already released bytes cannot be recalled. See Phase 1B.2 for exact observation/error semantics and crash/transport limitations.

Persist verification outcomes separately from ingestion state: `VERIFIED`, `MISMATCH`, `MISSING`, `AUTHENTICATION_FAILED`, or `ERROR`. A successful check is a time-specific observation, not a permanent guarantee. Failed validation blocks that retrieval and preserves the original and diagnostic history; it never silently replaces content or updates the baseline hash.

## Persistence, history, and operations

Use separate migration and runtime database credentials. Runtime privileges prohibit update/delete of acquisition facts and historical custody, verification, and audit records; mutable workflow state uses separate constrained operations or tables. These controls do not restrain a database owner or compromised privileged host.

Successful state changes and their required audit events commit together. Denied and failed operations need a separate audit transaction because the business transaction may roll back. Operational logs supplement, but do not replace, the audit record.

Backups must preserve a recoverable relationship among database state, ciphertext objects, and key versions. Restore drills verify availability and hashes. Production deployment assumptions and attacker-specific limitations are defined in [security-model.md](security-model.md); custody rules are defined in [chain-of-custody.md](chain-of-custody.md).

## Decisions still required

- Authentication and initial identity/membership provisioning are selected for Phase 1A in [phase-1a.md](phase-1a.md); production identity lifecycle and operational hardening remain open.
- Concrete size, concurrency, timeout, quota, and rate-limit budgets.
- Filesystem/platform guarantees, durable publication implementation, and reconciliation timing.
- Versioned encryption encoding, canonical authenticated metadata, nonce allocation and per-key usage limits.
- Production key provider, rotation/recovery procedure, and backup custody.
- Audit checkpoint destination and independent verification authority for stronger database-attack detection.
- Retention, legal hold, account departure, and exceptional custody reassignment policy.

Resolve each prerequisite before implementing its dependent workflow; do not silently substitute weaker behavior.
