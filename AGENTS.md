# Secure Digital Evidence Vault — Codex Instructions

## Project Goal

Build a production-quality Java application for secure digital evidence storage and forensic chain-of-custody management.

This is a serious cybersecurity and backend-engineering portfolio project, not a CRUD tutorial application.

## Planned Technology

- Java 21+
- Spring Boot
- Spring Security
- Maven
- PostgreSQL
- Docker
- JUnit 6 (managed by Spring Boot)
- Testcontainers

Introduce additional technologies only when they solve a real project requirement.

## Core Security Principles

Security and forensic integrity are primary requirements.

Never:

- hardcode passwords
- hardcode API keys
- hardcode encryption keys
- commit `.env` files
- commit database credentials
- commit private keys
- log authentication tokens
- log encryption keys
- weaken security controls simply to make tests pass

Secrets must come from environment variables or an appropriate secret-management mechanism.

Only safe placeholder values may appear in `.env.example`.

## Evidence Integrity

Digital evidence must be treated as immutable after acquisition.

The system should support:

- SHA-256 integrity verification
- cryptographically secure evidence storage
- chain-of-custody history
- tamper detection
- immutable audit events
- evidence metadata
- authorization boundaries
- secure evidence access

Never modify original uploaded evidence in place.

## Engineering Requirements

Prefer:

- clear domain boundaries
- small focused classes
- explicit interfaces where useful
- dependency injection
- meaningful exceptions
- database migrations
- defensive validation
- transactional consistency
- automated tests

Avoid unnecessary abstractions and premature microservices.

Start as a modular monolith unless a demonstrated requirement justifies splitting services.

## Testing

Important business and security behavior must have automated tests.

Prefer:

- unit tests for domain logic
- integration tests for persistence and security
- Testcontainers for database integration tests

Security-critical functionality is not complete without appropriate tests.

## Codex Workflow

Before implementing a substantial feature:

1. Inspect the relevant existing code and documentation.
2. Understand the domain requirement.
3. Update the plan when architecture changes.
4. Implement the smallest complete vertical slice.
5. Run the relevant tests.
6. Investigate failures instead of bypassing them.
7. Summarize meaningful architectural decisions.

Do not rewrite large working sections unnecessarily.

Do not generate large numbers of placeholder classes.

Do not claim functionality works unless it has actually been executed or tested.

## Git

Never commit generated build artifacts, secrets, credentials, cryptographic keys, or uploaded evidence.

Use small and meaningful commits.

Preferred commit prefixes:

- `feat:`
- `fix:`
- `test:`
- `docs:`
- `refactor:`
- `security:`
- `build:`

## Priority

When requirements conflict, prioritize:

1. Evidence integrity
2. Security
3. Correctness
4. Testability
5. Maintainability
6. Performance
7. Convenience
