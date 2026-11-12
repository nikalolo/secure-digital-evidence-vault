# Secure Digital Evidence Vault

A planned Java backend for secure digital evidence acquisition, controlled retrieval, and attributable chain-of-custody management. The project focuses on forensic integrity, authorization, recoverable storage workflows, and security testing.

## Project status

The local [frontend foundation](docs/frontend.md) provides a React + TypeScript
shell, accessible navigation, and explicitly disconnected page previews. See the
guide for exact installation, startup, and verification commands. Authentication
and backend API integration are not implemented in this milestone.

Run the [isolated evidence lifecycle demo](docs/demo.md) for real HTTP acquisition,
integrity checks, access-denied cases, custody transfer and verified retrieval.

Evidence metadata discovery adds authenticated READY-only list/detail GET routes, explicit acquisition metadata DTOs, bounded keyset pagination and append-only metadata-access auditing. Explicit case investigators/managers, analysts and auditors can read metadata; ADMIN has no bypass and AUDITOR gains no byte access. Additive V8 preserves V1-V7, evidence bytes and custody workflows. See [API, pagination, permissions and limits](docs/evidence-metadata-discovery.md). Java 21 clean verify passed **172 tests** on 2026-11-08 (141 baseline plus 31 new), zero failures/errors/skips. Ready for security review; earlier checkpoints below are historical.

Phase 1C adds custody requests, acceptance, rejection, cancellation, explicit 24-hour expiry and immutable history. See [Phase 1C API, database safeguards and operational limits](docs/phase-1c.md). Current-custodian and named-recipient authorization are case-scoped; custody does not grant evidence-byte access. V6 is additive and preserves V1-V5 and existing encrypted evidence. Java 21 Maven clean verify passed all 117 tests (91 previous plus 26 custody cases) on 2026-11-05, with zero failures/errors/skips. Phase 1C is ready for final security review; earlier phase descriptions below are historical.

Phase 0, Phase 1A and Phase 1B.1 are complete. Phase 1B.2 adds authorized downloads and independent integrity verification with append-only read auditing, building on bounded encrypted ingestion and immutable initial custody. ADMIN has no automatic case access. Custody transfers and reports remain planned. Only aggregate health is public; all other supported operations require authentication and service authorization.

See [Phase 1B.2 endpoints, permissions, failure outcomes, audit semantics and limits](docs/phase-1b-2.md). GET `/api/cases/{caseId}/evidence/{evidenceId}/download` authenticates GCM and checks SHA-256 before releasing any bytes. POST on the corresponding `/verify` route requires CSRF and returns an integrity observation without plaintext. Explicit investigator/manager or analyst membership is required; AUDITOR cannot use either endpoint. Reads are limited to 16 MiB per object and two concurrent operations by default (`VAULT_EVIDENCE_CONCURRENT_READS`, range 1–8).

Phase 1B.2 verification: Java 21 Maven `clean verify` passed all 89 tests on 2026-11-05 (66 baseline plus 23 new; zero failures/errors/skips), including PostgreSQL authorization, crypto failures, audit rollback, concurrency and populated V4-to-V5 read compatibility. Implementation awaits final security review.

See [Phase 1A API, secure provisioning, TLS, and limitations](docs/phase-1a.md) before running the application. No accounts are created on normal startup.

Normal server startup also requires an external evidence key and a pre-provisioned private directory. See [Phase 1B.1 API, key setup, ciphertext format, recovery and limitations](docs/phase-1b-1.md). Offline identity provisioning needs no evidence configuration.

## Implemented first workflow

An authenticated investigator uploads evidence into an assigned case. The vault preserves the acquired bytes in encrypted storage, records their SHA-256 digest and initial custody, and supports authorized retrieval and time-specific integrity verification with audit records.

Later slices add accepted custody transfers, richer case workflows, independently checked audit history, operational key recovery, and forensic reports.

## Architecture and technology

A modular monolith with a single initial application instance, PostgreSQL for metadata/history, and private filesystem storage for encrypted evidence.

Stack: Java 21, Spring Boot 4.1.2, Spring Security, Spring Data JPA, Maven Wrapper, PostgreSQL, Flyway database migrations, Docker Compose, Boot-managed JUnit 6, and Testcontainers. Microservices, Kubernetes, blockchain, and distributed storage are outside the initial scope.

## Windows host build

GitHub Actions runs Java 21 `clean verify` with PostgreSQL Testcontainers, resolved dependency vulnerability checks and redacted Git-history/source secret scanning. See [CI/security checks, local commands and failure diagnosis](docs/ci-security.md). GitHub-hosted execution must confirm the new workflow before relying on its status checks.

Run from `D:\Projects\secure-digital-evidence-vault` in PowerShell with Java 21 and `JAVA_HOME` configured. Maven runs on the host, never inside Docker. Keep the wrapper distribution, dependency cache, and temporary downloads on D:

```powershell
$env:MAVEN_USER_HOME = 'D:\MavenRepository'
$env:TEMP = Join-Path $PWD 'tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
.\mvnw.cmd -version
.\mvnw.cmd '-Dmaven.repo.local=D:\MavenRepository' compile test
.\mvnw.cmd '-Dmaven.repo.local=D:\MavenRepository' package
```

`test` runs security tests without PostgreSQL. `package` also compiles integration tests and produces the executable JAR, but does not execute integration tests. Full verification uses:

```powershell
.\mvnw.cmd '-Dmaven.repo.local=D:\MavenRepository' verify
```

Before `verify` or `docker compose up`, ensure Docker's Linux engine is running and verify Docker Desktop's disk image location is on D:. A Linux `DockerRootDir` alone does not establish the host drive. Integration tests use a disposable PostgreSQL container with random test passwords, the same role bootstrap SQL as Compose, and the real Flyway migration. They verify startup, restricted runtime privileges, public aggregate health, denied routes, and the Phase 1A identity/case authorization behavior described in docs/phase-1a.md. Docker unavailability fails full verification; tests are not automatically skipped.

Failsafe disables Testcontainers' Ryuk helper because it mounts the Docker socket. No privileged containers or container socket mounts are used. The JUnit Testcontainers extension stops PostgreSQL after normal test completion; a forcibly terminated JVM can leave test containers requiring manual cleanup. Run integration tests through Maven so this configuration applies.

## Local database and application

Copy `.env.example` to a private `.env` and supply distinct, nonblank admin, migration, and runtime passwords. Never commit it. After verifying Docker storage on D:, start PostgreSQL with `docker compose up -d postgres`. It binds only to localhost. The bootstrap SQL initializes roles and the `vault` schema only on a new volume; changing `.env` does not rotate existing database credentials. Do not delete a populated volume to apply configuration changes.

Compose reads `.env`; Java and Maven do not. Export `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `DB_MIGRATION_USERNAME`, and `DB_MIGRATION_PASSWORD` into the application process environment before running:

```powershell
.\mvnw.cmd '-Dmaven.repo.local=D:\MavenRepository' spring-boot:run
```

Flyway uses the migration role; JPA uses the restricted runtime role with schema validation and no automatic schema creation. Required credentials have no defaults. V1 records the foundation; V2 creates identity, case, membership and security events; V3 adds acquisition facts, encryption metadata, constrained ingestion state, ingestion events and initial custody with explicit runtime grants. V4 requires every new ingestion row to start unowned in STAGING, complementing V3's transition guards without changing existing evidence.

V5 adds append-only read audit/verification observations and a restricted shared-lock read-authorization function. It does not rewrite existing evidence or V1–V4.

## Security scope

The vault is intended to preserve what it receives; it cannot establish the truth of submitted evidence or its pre-ingestion provenance. Application-level immutability, encrypted storage, and integrity verification have different guarantees against application users, storage attackers, database attackers, and a compromised host. SHA-256, AES-GCM, and hash chaining alone do not provide absolute forensic integrity.

## Specification

- [Project goals](GOALS.md)
- [Development plan and acceptance criteria](PLANS.md)
- [Modular architecture and unresolved decisions](docs/architecture.md)
- [Security model and trust boundaries](docs/security-model.md)
- [Chain-of-custody semantics](docs/chain-of-custody.md)
- [Contributor instructions](AGENTS.md)
