# Project Goals

## Primary Goal

Build a professional Secure Digital Evidence Vault that demonstrates advanced Java backend engineering and cybersecurity principles.

The project should resemble a real forensic evidence management system rather than a basic CRUD application.

## Core Capabilities

The completed system should support:

- secure digital evidence ingestion
- cryptographic hashing
- evidence integrity verification
- encrypted evidence storage
- investigation and case management
- chain-of-custody tracking
- audit logging that is append-only for application users, with independently checked tamper evidence as a later capability
- authentication
- role-based access control
- secure evidence retrieval
- evidence metadata management
- forensic report generation
- automated security and integration testing

## Security Goals

The system aims to protect the following assets under the threat model and trust assumptions in [docs/security-model.md](docs/security-model.md):

- evidence confidentiality
- evidence integrity
- recorded evidence provenance and authenticity claims, without asserting that submitted material is truthful
- chain-of-custody history
- user credentials
- cryptographic secrets
- audit records

Application operations must never modify original evidence after acquisition. Attributed corrections must preserve acquisition facts and earlier statements.

Integrity verification must detect missing content, authentication failures, and differences from the acquisition digest when the relevant keys, baseline, and verifier remain trustworthy. Verification is a time-specific observation, not continuous assurance. SHA-256, AES-GCM, and hash chaining alone do not establish absolute forensic integrity or source authenticity. Privileged database rewriting and host compromise require explicitly stated limitations and independently protected references for stronger detection.

## Engineering Goals

The project should demonstrate:

- Java 21+
- Spring Boot
- Spring Security
- PostgreSQL
- database migrations
- transaction management
- clean domain modeling
- defensive validation
- cryptographic APIs
- secure file handling
- automated testing
- Testcontainers
- Docker
- structured logging
- REST API design

## Portfolio Goal

The finished repository should clearly demonstrate knowledge beyond standard CRUD development.

Important concepts include:

- cryptography
- digital forensics
- secure backend architecture
- authorization
- auditability
- data integrity
- transactional consistency
- threat modeling
- testing
- containerized infrastructure

## Non-Goals

For the first version, do not prioritize:

- microservices
- Kubernetes
- blockchain
- AI-based evidence analysis
- mobile applications
- complex frontend frameworks
- distributed storage

These may be considered later only if they provide meaningful value.
