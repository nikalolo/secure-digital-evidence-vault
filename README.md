# Secure Digital Evidence Vault

A Java backend MVP for acquiring digital evidence, preserving the received bytes,
controlling case access, and recording accountable custody changes. It separates
evidence integrity, access auditing, and custody: downloading a copy does not
transfer responsibility, and a matching digest does not establish source authenticity.

## Implemented scope

| Workflow | Backend | React interface |
| --- | --- | --- |
| Identity | HTTP Basic authentication, active identities, BCrypt passwords, offline provisioning | HTTPS sign-in, identity/CSRF bootstrap, transient credentials, local sign-out |
| Cases | Creation, authorized discovery/details, additive membership grants | Connected forms and case views |
| Acquisition | Bounded raw upload, SHA-256, AES-256-GCM, idempotent READY replay, initial custody | Upload and explicit same-attempt retry; no preview |
| Discovery | READY-only metadata, case-scoped keyset pagination, access auditing | Connected list/details and cursor navigation |
| Read and verify | Authenticated download and independent integrity observation, required read auditing | Explicit download and Verify Integrity controls |
| Custody | Request, accept, reject, cancel, explicit expiry, sequenced history | Paginated history and explicit transfer commands with confirmed outcomes and exact-attempt retry |

READY means acquisition publication committed; it is not a current integrity check.

This is a portfolio MVP with security regression tests and explicit deployment
limits. It is not production-certified or forensic-certified and makes no claim
of legal admissibility.

## Stack and architecture

Java 21, Spring Boot 4.1.2, Spring Security, Maven Wrapper 3.9.11, PostgreSQL
17.11, Flyway, Docker Compose, Boot-managed JUnit 6, and Testcontainers.
The interface uses React 19, TypeScript, Vite, and Playwright.

The application is a modular monolith organized into identity, cases, and evidence
packages. Controllers call services that coordinate policy, cryptography, private
filesystem storage, and persistence. Persistence primarily uses parameterized
`JdbcTemplate`, PostgreSQL functions, and explicit Spring transactions. Spring
Data JPA remains a dependency with Hibernate schema validation configured; it is
not the application's primary persistence model.

```mermaid
flowchart LR
    UI[React browser] -->|HTTPS and explicit Basic| Edge[Local Vite proxy]
    Edge -->|Fixed loopback HTTP| API[Spring MVC and Security]
    API --> Services[Identity / Cases / Evidence services]
    Services -->|JDBC and explicit transactions| DB[(PostgreSQL metadata and histories)]
    Services --> Crypto[AES-GCM and SHA-256]
    Crypto --> Storage[(Private ciphertext directory)]
    Key[External environment key] --> Crypto
```

The proxy is a local development boundary, not a production hosting design.
See the [architecture](docs/architecture.md) and [security model](docs/security-model.md).

## Authentication and authorization

HTTP Basic credentials are checked on every API request. Passwords use BCrypt
with cost 12; normal startup creates no accounts. An offline command provisions
identities, with ADMIN required first. There is no public registration or identity
administration HTTP API.

Global roles bound eligibility; active case memberships grant resource scope.
INVESTIGATOR with MANAGER/INVESTIGATOR responsibility can acquire and read evidence;
ANALYST with ANALYST responsibility can download and verify. AUDITOR can read
assigned metadata and custody history, but cannot access evidence bytes. ADMIN
has no automatic case or evidence access. Membership grants require the case manager.
Services reload policy and sensitive operations hold policy locks through commit.

CSRF protection remains enabled, including for Basic authentication. Mutations
require a token from `/api/auth/csrf` and its session cookie; the browser fetches
a fresh token before each attempt. Sessions hold CSRF state, not login state;
cookies default to Secure, HttpOnly, SameSite=Strict and a 15-minute idle timeout.
The browser keeps credentials in private memory; refresh requires sign-in again.
Local sign-out does not revoke server credentials.

## Acquisition, encryption, and integrity

Uploads are raw `application/octet-stream`, bounded to 10 MiB by default
(configurable up to 16 MiB), with two concurrent uploads by default. Multipart
spooling is disabled. Filenames are validated display metadata, never storage paths.

The backend hashes acquired plaintext with SHA-256 and reserves immutable metadata
and a per-key unique nonce. It exclusively creates an opaque ciphertext object,
uses AES-256-GCM with acquisition metadata as authenticated additional data, forces
the file, then reads it back and verifies it. READY publication, initial custody,
and success audit commit together. Original acquired evidence is never replaced
in place. Exact authorized READY retries return the original acquisition; conflicting
or unresolved attempts return 409.

Downloads authenticate GCM and compare SHA-256 before releasing any plaintext.
Verification returns a time-specific observation without releasing bytes. Reads
are bounded to 16 MiB and default to two concurrent operations shared by download
and verification. A required audit failure blocks release; server write completion
does not prove client receipt. See [acquisition and recovery](docs/phase-1b-1.md)
and [read semantics](docs/phase-1b-2.md).

## Custody, migrations, and audit safeguards

The [custody API](docs/phase-1c.md) records internal accountable responsibility.
One pending transfer is permitted per evidence item. Only the named recipient can
accept; rejection, requester cancellation, and an explicit expiry operation retain
the current custodian. The deadline is 24 hours, with no background expiry worker.
Expected versions, per-evidence row locks, and unique sequences serialize competing
commands. Custody does not grant byte access. The [browser custody workflow](docs/frontend-custody.md)
integrates these APIs; deadline visibility requires a matching backend receipt, and
ambiguous acknowledgements require reconciliation or explicit same-attempt retry.

Flyway migrations [V1](src/main/resources/db/migration/V1__initialize_schema.sql)
through V8 define the schema,
ingestion constraints, read auditing, custody functions, membership policy locks,
and metadata discovery. Migration and runtime database credentials are separate.
Runtime grants and database constraints restrict original facts and histories;
custody mutations use narrow functions with fixed search paths. Required business
state and audit changes commit atomically. Denial auditing has deliberately limited
filter coverage; histories are append-only under runtime privileges, with no
independent tamper checkpoint protecting against a database owner.

See [metadata pagination](docs/evidence-metadata-discovery.md),
[membership concurrency](docs/membership-authorization-concurrency.md), and
[custody semantics](docs/chain-of-custody.md).

## Prerequisites and local setup

- JDK 21; set `JAVA_HOME` and confirm the wrapper uses it.
- Maven Wrapper included; no global Maven installation required. Initial resolution needs network access.
- Docker with a Linux engine for PostgreSQL and integration tests. Compose pins `postgres:17.11-alpine`.
- Node `>=24.22.0 <25` and npm 11.19.1 for the interface; `engine-strict` is enabled.
- Python 3.11+ for demos/check helpers; OpenSSL and Google Chrome for local browser tests.
- A browser-trusted development certificate with IP SAN `127.0.0.1` for interactive sign-in.

Follow [local setup](docs/local-setup.md) for database secrets, environment export,
private storage permissions, the external 32-byte encryption key, synthetic identity
provisioning, and backend/frontend startup. Compose reads a private `.env`; Java
and Maven do not. Only placeholders belong in [.env.example](.env.example).
No credentials, keys, certificates, or uploaded evidence belong in Git.

## Synthetic demonstration

The [demo guide](docs/demo.md) runs a separate disposable PostgreSQL environment
and the packaged backend with generated identities, an ephemeral encryption key,
and synthetic bytes. It demonstrates acquisition, denials, metadata, verification,
accepted custody transfer, unchanged originals, and verified retrieval.

From the repository root in PowerShell, after configuring JDK 21 and Docker:

```powershell
.\mvnw.cmd package
docker pull postgres:17.11-alpine
python scripts/demo/demo.py --java "$env:JAVA_HOME\bin\java.exe"
```

This HTTP-only harness disables Secure cookies only in its isolated loopback child
process. The separate [real browser acceptance](docs/frontend.md#isolated-real-backend-acceptance)
uses HTTPS and Secure cookies. Both own their resources and preserve private
diagnostics under ignored `tmp/`; forced termination can leave resources requiring
ownership-checked cleanup. Never use real accounts or evidence in either demo.

## Tests and checks

Run from the repository root in PowerShell:

```powershell
.\mvnw.cmd test
.\mvnw.cmd verify
python scripts/ci/checks.py secrets
```

`test` runs unit/security/storage/crypto/custody tests without PostgreSQL.
`verify` also runs real PostgreSQL Testcontainers integration tests and migrations;
Docker absence is a failure. `package` produces the executable and runs unit tests,
but does not execute integration tests. On Linux use `sh mvnw` and `python3`.
The [CI guide](docs/ci-security.md) describes full verification, report gates,
dependency scanning, and redacted full-history/source secret scans.

From `frontend/` in PowerShell:

```powershell
npm.cmd ci
npm.cmd run build
npm.cmd run lint
npm.cmd test
python ../scripts/ci/frontend_reports.py
```

`build` includes typechecking; `test` runs Node tests and desktop/mobile browser
tests with mocked APIs. Real backend acceptance is a separate opt-in command.
Use `npm` on other shells. See [frontend setup and tests](docs/frontend.md).

The [reproducibility record](docs/reproducibility.md) distinguishes commands
executed for this documentation review from inspected steps and prior test reports.
Testcontainers' Ryuk is disabled; normal JUnit teardown stops its database, while
a killed JVM can leave a container. Do not use broad Docker prune or delete volumes.

## Security assumptions and known limitations

- One application instance and one authoritative private storage directory per database.
  The host, application process, database owners, and credential holders remain trusted.
- Evidence-file encryption does not encrypt PostgreSQL metadata. No KMS/HSM,
  historical-key registry, rotation command, or automated key recovery exists.
  Losing the key loses availability; coordinated database/ciphertext/key backups
  and restore drills remain operator responsibilities. An older database restore
  requires a fresh encryption key before new acquisitions.
- Startup reconciles abandoned ingestion attempts; uncertain client outcomes and
  unowned objects still require operator review. Windows lacks portable directory
  fsync here, and localized Windows ACL compatibility needs review. No unconditional
  power-loss durability guarantee is made.
- Limits constrain memory and concurrency; production rate limits, quotas, TLS/edge
  hosting, monitoring, retention, and recovery procedures require deployment work.
  See the [edge limits a deployment must provide](docs/security-model.md#deployment-requirements-for-availability).
  Case discovery is capped at 100; evidence pages are live views, not export snapshots.
- Hashes and GCM detect faults against trusted baselines when checked. They do not
  establish pre-ingestion provenance or protect against a compromised host/database
  owner. Authorized recipients can copy exported files; browser handoff proves no receipt.
- No general audit-query API, continuous integrity monitor, comprehensive filter/login
  audit coverage, or independent audit-chain/checkpoint verification is implemented.

## Excluded from this MVP

Reports/forensic exports, evidence annotations and
collection-provenance forms, identity lifecycle/admin UI, membership removal API,
exceptional custody reassignment, automatic transfer expiry, retention/legal hold,
large-file streaming, key rotation/recovery, independent audit checkpoints,
multi-tenancy, distributed storage, high availability, microservices, Kubernetes,
and blockchain are future work outside the implemented MVP.

For presentation, sanitized screenshots of synthetic case/evidence views would
complement the architecture diagram above. They must exclude credentials and real data.

## License

No project license has been selected. The repository owner must approve the
licensing decision before a license is added.
