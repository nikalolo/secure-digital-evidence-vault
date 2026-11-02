# Development Plan

## Phase 0 — Project Foundation

Goal: establish a safe and maintainable repository before implementing features.

Tasks:

- define project goals
- define architecture
- define security model
- define chain-of-custody rules
- configure Git
- configure secret handling
- define development workflow
- create initial Spring Boot project
- configure PostgreSQL
- configure database migrations
- configure Docker
- configure testing infrastructure

Deliverable:

A clean project that builds, starts, connects to PostgreSQL, and has automated tests.

---

## Phase 1 — Core Domain Model

Goal: model the forensic evidence lifecycle correctly before implementing complex infrastructure.

Initial domain concepts:

- User
- Role
- InvestigationCase
- Evidence
- EvidenceFile
- CustodyEvent
- IntegrityVerification
- AuditEvent

Important rules:

- evidence receives a unique identifier
- original evidence must remain immutable
- every evidence item belongs to an investigation case
- every important action generates an audit event
- custody transfers must be recorded
- integrity verification results must be stored

Deliverable:

Tested domain model and database schema.

---

## Phase 2 — Secure Evidence Ingestion

Goal: safely accept digital evidence.

Implement:

- evidence upload
- file-size validation
- allowed metadata validation
- secure generated storage names
- SHA-256 calculation during ingestion
- evidence metadata persistence
- safe filesystem storage
- duplicate detection where appropriate

Security requirements:

- never trust uploaded filenames
- protect against path traversal
- enforce configurable upload limits
- do not execute uploaded evidence
- do not expose evidence storage directly through the web server

Deliverable:

An authenticated user can securely ingest evidence and receive an evidence identifier and SHA-256 hash.

---

## Phase 3 — Evidence Integrity

Goal: detect evidence modification.

Implement:

- SHA-256 verification
- integrity-check endpoint/service
- stored original hash
- verification history
- integrity status

Example statuses:

- VERIFIED
- MISMATCH
- MISSING
- ERROR

Deliverable:

The system can prove whether stored evidence still matches its original acquisition hash.

---

## Phase 4 — Authentication and Authorization

Goal: restrict forensic operations to authorized users.

Implement:

- authentication
- password hashing
- Spring Security
- role-based access control

Initial roles:

- ADMIN
- INVESTIGATOR
- ANALYST
- AUDITOR

Example permissions:

ADMIN:
- manage users
- manage roles
- access administrative functions

INVESTIGATOR:
- create cases
- ingest evidence
- transfer custody
- access assigned cases

ANALYST:
- inspect assigned evidence
- perform integrity verification

AUDITOR:
- read audit and custody history
- cannot modify evidence

Deliverable:

Security tests prove unauthorized users cannot access protected operations.

---

## Phase 5 — Chain of Custody

Goal: maintain a defensible history of evidence possession and access.

Implement custody events such as:

- COLLECTED
- INGESTED
- TRANSFERRED
- ACCESSED
- ANALYZED
- EXPORTED
- VERIFIED

Each custody event should contain:

- evidence identifier
- action
- actor
- timestamp
- reason
- previous custodian where applicable
- new custodian where applicable

Deliverable:

Every evidence item has a chronological custody history.

---

## Phase 6 — Tamper-Evident Audit Log

Goal: make modification of historical audit records detectable.

Implement:

- immutable audit events
- previous-event hash
- current-event hash
- canonical event serialization
- chain verification

Concept:

Audit Event 1
↓ hash
Audit Event 2
↓ hash
Audit Event 3

Changing Event 1 should invalidate later verification.

Deliverable:

The application can verify the integrity of its audit history.

---

## Phase 7 — Evidence Encryption

Goal: protect evidence confidentiality at rest.

Implement:

- authenticated encryption
- AES-GCM
- secure nonce generation
- encryption key supplied externally
- encrypted evidence storage
- secure decryption for authorized retrieval

Never:

- hardcode encryption keys
- reuse GCM nonces with the same key
- store plaintext evidence unnecessarily

Deliverable:

Evidence stored on disk is encrypted and only accessible through authorized application operations.

---

## Phase 8 — Case Management

Goal: organize evidence into realistic investigations.

Implement:

- create investigation
- update case metadata
- assign investigators
- attach evidence
- case status
- case timeline

Example statuses:

- OPEN
- ACTIVE
- SUSPENDED
- CLOSED
- ARCHIVED

Deliverable:

The system behaves like an actual forensic evidence-management platform rather than a file uploader.

---

## Phase 9 — Reporting

Goal: produce defensible investigation records.

Implement reports containing:

- case information
- evidence inventory
- evidence hashes
- integrity results
- chain-of-custody history
- relevant audit events

Possible formats:

- JSON
- CSV
- PDF later if justified

Deliverable:

Investigators can export structured forensic records.

---

## Phase 10 — Security Hardening

Perform focused security review.

Test:

- broken access control
- IDOR
- path traversal
- malicious filenames
- oversized uploads
- authentication bypass
- privilege escalation
- sensitive-data exposure
- log injection
- database constraint bypass
- cryptographic misuse

Also add:

- security headers
- rate limiting where useful
- input validation
- structured security logging

Deliverable:

Documented threat model and security test results.

---

## Phase 11 — Portfolio and Production Quality

Finalize:

- README
- architecture diagrams
- API documentation
- threat model
- screenshots
- test documentation
- Docker setup
- GitHub Actions
- example demo workflow

The repository should clearly explain:

1. the problem being solved
2. the security model
3. the forensic integrity guarantees
4. the architecture
5. how to run the system
6. how it was tested

## Development Rule

Do not attempt to implement all phases at once.

For each phase:

1. plan
2. implement
3. test
4. review
5. commit
6. continue

Prefer small complete vertical slices over large unfinished feature sets.