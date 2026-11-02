# Secure Digital Evidence Vault

A planned Java backend for secure digital evidence acquisition, controlled retrieval, and attributable chain-of-custody management. The project focuses on forensic integrity, authorization, recoverable storage workflows, and security testing.

## Project status

Specification and design stage. The capabilities below are planned, not implemented or verified. There is no runnable Spring Boot application or supported setup procedure yet.

## Planned first workflow

An authenticated investigator uploads evidence into an assigned case. The vault preserves the acquired bytes in encrypted storage, records their SHA-256 digest and initial custody, and supports authorized retrieval and time-specific integrity verification with audit records.

Later slices add accepted custody transfers, richer case workflows, independently checked audit history, operational key recovery, and forensic reports.

## Architecture and technology

A modular monolith with a single initial application instance, PostgreSQL for metadata/history, and private filesystem storage for encrypted evidence.

Planned stack: Java 21+, Spring Boot, Spring Security, Maven, PostgreSQL, Flyway database migrations, Docker, JUnit 5, and Testcontainers. Microservices, Kubernetes, blockchain, and distributed storage are outside the initial scope.

## Security scope

The vault is intended to preserve what it receives; it cannot establish the truth of submitted evidence or its pre-ingestion provenance. Application-level immutability, encrypted storage, and integrity verification have different guarantees against application users, storage attackers, database attackers, and a compromised host. SHA-256, AES-GCM, and hash chaining alone do not provide absolute forensic integrity.

## Specification

- [Project goals](GOALS.md)
- [Development plan and acceptance criteria](PLANS.md)
- [Modular architecture and unresolved decisions](docs/architecture.md)
- [Security model and trust boundaries](docs/security-model.md)
- [Chain-of-custody semantics](docs/chain-of-custody.md)
- [Contributor instructions](AGENTS.md)
