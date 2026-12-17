# Phase 1A: identities and authorized investigation cases

This report describes the accepted Phase 1A baseline. Phase 1B.1 subsequently adds evidence ingestion and initial custody as documented in [phase-1b-1.md](phase-1b-1.md); statements below about absent evidence functionality refer to the Phase 1A checkpoint.

The later [membership authorization concurrency correction](membership-authorization-concurrency.md) adds V7 without changing V1-V6. Membership grants now lock actor/target identities in UUID order, then the manager membership, retaining SHARE locks through grant/audit commit. This closes the privileged policy-edit gap left by the original grant-only advisory lock. The linked report defines live single-row edits, multi-row maintenance restrictions, transaction guarantees and regression coverage; other Phase 1A operations are unchanged.

At this historical checkpoint, scope was local identities, case creation,
metadata reads/lists and additive assignments. Evidence acquisition, cryptography,
retrieval, custody transfers and browser integration were implemented afterward;
see the [current README](../README.md). Reporting remains future work.

## Authentication and transport

HTTP Basic authenticates each `/api/**` request against PostgreSQL. User IDs are stable random UUIDs; usernames are unique, lowercase ASCII identifiers (3?100 characters). Each user has one global role: ADMIN, INVESTIGATOR, ANALYST, or AUDITOR. Disabled users cannot authenticate. BCrypt cost 12 hashes passwords; provisioning requires at least 16 characters and at most 72 UTF-8 bytes. No plaintext password or generated default account is persisted or logged. There is no registration, login-form, JWT, or identity-management API.

`GET /api/auth/me` demonstrates authentication and returns only identity and authorities. Authentication is not saved to an HTTP session. Send Basic credentials on every request. Invalid, unknown, disabled, and absent credentials receive 401. Do not put passwords in URLs or command-line arguments, and never log Authorization headers or request credentials.

CSRF protection remains enabled because browsers may automatically resend Basic credentials. Authenticate `GET /api/auth/csrf`, retain the returned session cookie in a private cookie jar, and send the returned `token` in the named header (`X-CSRF-TOKEN`) on each POST. The session stores only the CSRF token, not authentication. Cookies are HttpOnly, SameSite=Strict, Secure by default, and expire after 15 minutes of inactivity. An absent or incorrect token receives 403. Tests explicitly disable Secure cookies on their loopback HTTP server. `SESSION_COOKIE_SECURE=false` is only for isolated loopback development; use HTTPS whenever possible.

All non-local client traffic MUST use TLS. Terminate TLS at the application or a trusted reverse proxy; reject cleartext at the perimeter, keep the backend inaccessible to clients, protect the proxy-to-app hop, and strip untrusted forwarded headers. Forwarding is not automatically trusted by this configuration. Configure HSTS at the TLS endpoint (Spring Security also emits it on requests recognized as secure). PostgreSQL connections crossing a trust boundary require certificate-verified TLS, for example JDBC `sslmode=verify-full` with a trusted CA. Configure certificates and secrets externally.

Basic credentials are base64 encoded, not encrypted, and are replayable until changed or disabled. There is no logout capable of clearing browser-cached credentials, MFA, password recovery, automatic lockout, or built-in rate limiting. Deploy authenticated API traffic behind explicit request/body/concurrency and login rate limits. Avoid shared browser profiles. Client credential retention and account compromise remain operational risks. This is a small initial backend authentication mechanism, not a complete production identity platform.

## Offline identity provisioning

Normal server startup never provisions an identity. A trusted operator runs the packaged application in **non-web mode** with provisioning explicitly enabled. The same command provisions the initial ADMIN and later users; no default password or account is supplied. The first identity MUST be ADMIN. Duplicate usernames fail without overwriting existing credentials. This command uses the existing migration DataSource for identity insertion and records IDENTITY_PROVISIONED atomically with creation. Runtime credentials cannot insert, update, or delete identities.

After building, export the existing DB configuration privately (DB_URL, DB_USERNAME, DB_PASSWORD, DB_MIGRATION_USERNAME, DB_MIGRATION_PASSWORD). Use a separate short-lived operator process, with a trusted terminal and secret injection where available:

```powershell
$env:VAULT_PROVISION_ENABLED = 'true'
$env:SPRING_MAIN_WEB_APPLICATION_TYPE = 'none'
$env:VAULT_PROVISION_USERNAME = 'your-admin-identifier'
$env:VAULT_PROVISION_ROLE = 'ADMIN'
$secret = Read-Host 'Initial administrator password' -AsSecureString
$env:VAULT_PROVISION_PASSWORD = [System.Net.NetworkCredential]::new('', $secret).Password
try {
    & "$env:JAVA_HOME\bin\java.exe" -jar target/secure-digital-evidence-vault-0.0.1-SNAPSHOT.jar
    if ($LASTEXITCODE -ne 0) { throw 'Provisioning failed; inspect the failure before retrying' }
} finally {
    Remove-Item Env:VAULT_PROVISION_PASSWORD, Env:VAULT_PROVISION_ENABLED, Env:SPRING_MAIN_WEB_APPLICATION_TYPE
    Remove-Item Env:VAULT_PROVISION_USERNAME, Env:VAULT_PROVISION_ROLE
    $secret.Dispose()
}
```

For subsequent users choose INVESTIGATOR, ANALYST, or AUDITOR (or another ADMIN) and their own strong secret. A normal HTTP startup with provisioning enabled is rejected; do not set provisioning variables in deployment defaults. Keep the migration credentials restricted to trusted provisioning/migration operators. Environment secrets are visible to privileged process/host administrators; this mechanism does not defend against a compromised host. The provisioning audit actor is the newly created identity, representing an operator bootstrap event; human operator attribution requires protected host/operator records. There is no HTTP account disable/reset/role-change operation yet. Emergency deactivation is an explicitly reviewed privileged database operation; preserve the user row and historical references. Do not improvise membership removal for future evidence custodians.

## Case policy and API

| Endpoint | Behavior |
| --- | --- |
| GET /api/auth/me | Authenticate and inspect current identity |
| GET /api/auth/csrf | Obtain token for POSTs |
| POST /api/cases | INVESTIGATOR creates a case and initial MANAGER membership; 201 and Location |
| GET /api/cases | Return at most 100 accessible cases, ordered by creation time and ID |
| GET /api/cases/{id} | Return authorized metadata; unknown and inaccessible IDs both return 404 |
| POST /api/cases/{id}/memberships | Explicit case MANAGER with INVESTIGATOR role assigns an active eligible user; 201 |

Create body: `{"title":"Investigation title","description":"Bounded case description"}`. Validation errors return bounded 400 responses without logging rejected request values or parser details. Title must be nonblank and at most 200 characters; description is required and at most 4000. Both fields reject U+0000 at the API and service boundaries before any case or successful-mutation audit insert. The creator is the responsible investigator; no independent reassignment operation exists yet. IDs and timestamps are server generated. The creator receives MANAGER responsibility in the same database transaction.

Endpoints that take a JSON body limit it to 64 KiB (65,536 bytes in UTF-8); an authorized request with a larger body receives 400. No endpoint reads form data. The CSRF check parses a form POST before authentication only when the token header is absent, and only up to 1 KB; a larger form then receives 413. These limits cap JSON and form parsing per request, not total memory use. Request rate, concurrency and slow clients still need limits at the edge.

Assignment body: `{"userId":"<existing-user-uuid>","responsibility":"ANALYST"}`. Responsibilities are MANAGER, INVESTIGATOR, ANALYST, and AUDITOR. MANAGER and INVESTIGATOR require an INVESTIGATOR identity; other responsibilities require the matching global role. A MANAGER can delegate the same management scope or narrower case scope. Ordinary INVESTIGATOR members, analysts, auditors, and admins cannot assign members. Disabled and nonexistent target accounts or incompatible responsibilities receive 400. Duplicate memberships receive 409. Assignments are additive; no replacement, removal, or reactivation API exists. Unauthorized managers receive 403 regardless of whether the requested case exists.

All reads require an active identity and active, role-compatible membership. Lists filter in SQL before returning records. A global ADMIN receives neither implicit membership nor case access. Database role changes cannot turn an old ANALYST membership into MANAGER access. These grants concern case metadata only; future evidence-byte access must define and test its own operation policy, especially for AUDITOR.

Services enforce authorization themselves, including outside HTTP. Persistence uses parameterized Spring JDBC through the existing DataSource and explicit transaction templates; the existing JPA infrastructure is preserved. Separate records model InvestigationCase and CaseMembership without creating unnecessary ORM relationships. Advisory transaction locks serialize membership grants per case; the primary key also prevents duplicates. Future revocation/edit workflows must define shared locking and commit-time rechecks before ingestion is added.

## Persistence and audit

Flyway V2 creates identities, investigation cases, memberships, and security events. Foreign keys retain user attribution; uniqueness, enum checks, bounded fields, and a BCrypt-format check reinforce application rules. Runtime permissions are SELECT-only for identities and SELECT/INSERT for cases, memberships, and events. No runtime UPDATE/DELETE privileges are granted. The migration discovers the one USAGE-only login role explicitly granted on the vault schema by the existing bootstrap; it fails closed if there is not exactly one. Provision schema ACLs only for the intended runtime role before migration. Migration owners and privileged database operators remain trusted.

Case creation, initial membership, and CASE_CREATED event commit together. MEMBERSHIP_ASSIGNED events and memberships also commit together. Audit failure rolls back the mutation. Authenticated case access/creation and membership authorization denials carry bounded audit context out of the business transaction. Only after that transaction rolls back and releases its connection does the service invoke the separate transactional denial recorder. Denial recording remains synchronous and independent of the rolled-back operation. The public case service uses a NEVER transaction guard: callers must not wrap it in an ambient transaction, which could retain a connection during denial recording. Private implementation methods use explicit transaction templates, with no transactional self-invocation. Successful mutations and their events still share one business transaction. Failed denial recording retains the denial and emits a fixed operational alert. Denied case IDs may reference nonexistent cases, so event case identifiers intentionally have no case foreign key. Events are append-only under runtime privileges; this is not independent tamper evidence against a database owner. Events can be inserted/forged by stolen runtime database credentials, which remain within the documented database trust boundary.

Authentication failures, malformed-input failures, CSRF denials, and general HTTP filter denials do not yet have persistent security events. Monitoring those outcomes, audit retention/export, independent tamper checks, full identity administration, case lifecycle/reassignment, list pagination, MFA/rate limiting, and richer operational controls remain incomplete. No evidence ingestion, original-content storage, encryption, custody transfer, or forensic reporting is implemented or implied by this phase.

## Verification

Run the Windows-host Maven Wrapper with Java 21, `D:\MavenRepository`, Docker running with storage on D:, and no Docker socket mounts:

```powershell
$env:JAVA_HOME = 'C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot'
$env:MAVEN_USER_HOME = 'D:\MavenRepository'
.\mvnw.cmd '-Dmaven.repo.local=D:\MavenRepository' clean verify
```

The four original MVC security tests and five original PostgreSQL integration tests are retained (the migration-version assertion now expects V2). New PostgreSQL/real-HTTP tests exercise credentials and disabled accounts, creator attribution, list filtering, admin isolation, IDOR denial, assignment eligibility and delegation, CSRF, absence of session authentication, revocation, database constraints/least privilege, atomic audit rollback, service authorization outside HTTP, and offline provisioning.

## Verification before security review fixes

On 2026-11-04, Windows-host Maven Wrapper `clean verify` completed with BUILD SUCCESS in 1 minute 31 seconds using Java 21.0.13, Spring Boot 4.1.2, D:\MavenRepository, and real PostgreSQL 17.11 Testcontainers. Docker Desktop's CustomWslDistroDir was verified as D:\DockerDesktopWSL. Ryuk remained disabled; no Docker socket was mounted into a container.

- Original MVC security tests: 4 passed.
- PostgreSQL integration tests: 16 passed (5 original + 11 new).
- Total: 20 passed; 0 failures, 0 errors, 0 skips.
- All eleven new tests listed below passed, including captured-log assertions and actual offline provisioning startup/shutdown.
- Audit rollback tests deliberately revoke event insertion privileges; their permission errors and fixed denial-audit alert are expected test output. The existing Mockito dynamic-agent warning remains non-failing.
- `git diff --check` passed. HEAD remains `1dab619`; no commit or push was performed.

## Test coverage added

| New integration test | Behavior checked |
| --- | --- |
| authenticatesPersistedUserAndRejectsInvalidDisabledAndMissingCredentials | Real PostgreSQL credentials, stable ID, safe response, invalid/disabled/absent credentials |
| creatorCanRetrieveAndListOnlyTheirCasesAndAdminHasNoBypass | Creator and responsible investigator attribution, timestamps, case lists, ADMIN isolation |
| membershipGrantsAreScopedAndDoNotAllowAnalystToManageMembers | Scoped assignments, analyst access, two-case IDOR denial, unauthorized changes |
| rejectsPrivilegeEscalationDuplicateAssignmentsAndInvalidInput | Role eligibility, disabled targets, duplicates, validation, rejected-value log protection |
| basicCredentialsDoNotBypassCsrfAndAuthenticationIsNotStoredInSession | CSRF enforcement and absent session authentication |
| databaseConstraintsAndRuntimePrivilegesProtectIdentityAndHistory | Uniqueness, foreign keys, password-hash constraints, append-only privileges, persisted audit |
| disabledAccountsAndRevokedMembershipsLoseAccessOnSubsequentRequests | Deactivation, membership revocation, denial audit persistence |
| auditFailureRollsBackCaseCreationAndMembershipGrant | Atomic mutation rollback and continued denial when audit storage fails; no credentials in captured logs |
| servicesRequireAnAuthenticatedVaultPrincipalOutsideHttp | Application-service boundary rejects calls without a real authenticated principal |
| offlineProvisioningHashesAndAuditsIdentitiesWithoutOverwritingExistingAccounts | First ADMIN requirement, BCrypt, audit, duplicate rejection, subsequent provisioning, non-web requirement |
| actualOfflineApplicationProvisionsThenExitsWithoutStartingHttp | Actual non-web application bootstrap and shutdown; no secrets in captured logs |

## Security review regression coverage

The full integration suite now uses a two-connection runtime pool and a three-second connection-acquisition timeout. The concurrent-denial regression pauses two real denied case reads after they acquire both connections, then waits until a legitimate HTTP request is queued for a connection. Releasing the reads must allow both denials and the legitimate request to finish; exactly one correctly attributed denial event per target must be persisted. The test asserts that the Hikari connection-timeout counter does not increase and that denial recording does not emit its failure alert. Latches and the pool's wait queue make the schedule deterministic; no sleep-based race is used.

Separate API and direct-service parameterized tests reject NUL in each field (four test cases), assert status 400, verify no case, initial membership, or CASE_CREATED event is persisted, and check that rejected values, passwords, and hashes are absent from response/exception text and captured logs. An additional test verifies that the Spring proxy rejects ambient transactions before entering the case service. The existing atomic-mutation rollback, audit-failure denial, authentication, authorization, IDOR, and CSRF tests remain in the suite.

## Verification after security review fixes

On 2026-11-04, Windows-host Maven Wrapper `clean verify` completed with BUILD SUCCESS in 1 minute 35 seconds using Java 21.0.13 and D:\MavenRepository. All 26 tests passed: 4 MVC security tests and 22 PostgreSQL integration tests. There were zero failures, errors, or skips. All 20 existing tests were retained; the six additional cases cover concurrent denials, API NUL rejection in each field, direct-service NUL rejection in each field, and the ambient-transaction guard. Successful-mutation audit rollback and failed-denial-audit behavior remain covered by the existing tests.

The deterministic concurrency test passed with both business connections occupied, a legitimate request queued, both denial events correctly persisted, and no increase in the connection-acquisition-timeout counter. NUL regressions verified bounded 400 responses/exceptions, no case/membership/successful-creation audit persistence, actual API constraint violations, and no rejected values or credentials in captured logs.

A commit-candidate and verification-log/report scan found no apparent credential/token literals, private keys, or unexpected sensitive files. Generated artifacts and the local verification log remain ignored. Expected permission-error logs come from the deliberate audit-failure test. The non-failing Mockito agent warning remains. `git diff --check` passed. No dependencies, migrations, authentication rules, CSRF policy, or case grants were changed by these security fixes. HEAD remains `1dab619`; nothing was committed or pushed.

## Changed files

- Private planning notes are excluded from the published documentation.
- Modified: [README.md](../README.md)
- Modified: [docs/architecture.md](architecture.md)
- Modified: [docs/security-model.md](security-model.md)
- Modified: [pom.xml](../pom.xml)
- Modified: [src/main/java/io/github/secureevidence/vault/config/SecurityConfiguration.java](../src/main/java/io/github/secureevidence/vault/config/SecurityConfiguration.java)
- Modified: [src/main/resources/application.yml](../src/main/resources/application.yml)
- Modified: [src/test/java/io/github/secureevidence/vault/EvidenceVaultApplicationIT.java](../src/test/java/io/github/secureevidence/vault/EvidenceVaultApplicationIT.java)
- Modified: [src/test/java/io/github/secureevidence/vault/config/SecurityConfigurationTests.java](../src/test/java/io/github/secureevidence/vault/config/SecurityConfigurationTests.java)
- Created: [docs/phase-1a.md](phase-1a.md)
- Created: [src/main/java/io/github/secureevidence/vault/cases/ApiExceptionHandler.java](../src/main/java/io/github/secureevidence/vault/cases/ApiExceptionHandler.java)
- Created: [src/main/java/io/github/secureevidence/vault/cases/CaseController.java](../src/main/java/io/github/secureevidence/vault/cases/CaseController.java)
- Created: [src/main/java/io/github/secureevidence/vault/cases/CaseMembership.java](../src/main/java/io/github/secureevidence/vault/cases/CaseMembership.java)
- Created: [src/main/java/io/github/secureevidence/vault/cases/CaseService.java](../src/main/java/io/github/secureevidence/vault/cases/CaseService.java)
- Created: [src/main/java/io/github/secureevidence/vault/cases/DenialRecorder.java](../src/main/java/io/github/secureevidence/vault/cases/DenialRecorder.java)
- Created: [src/main/java/io/github/secureevidence/vault/cases/InvestigationCase.java](../src/main/java/io/github/secureevidence/vault/cases/InvestigationCase.java)
- Created: [src/main/java/io/github/secureevidence/vault/identity/AuthenticationController.java](../src/main/java/io/github/secureevidence/vault/identity/AuthenticationController.java)
- Created: [src/main/java/io/github/secureevidence/vault/identity/IdentityProvisioning.java](../src/main/java/io/github/secureevidence/vault/identity/IdentityProvisioning.java)
- Created: [src/main/java/io/github/secureevidence/vault/identity/IdentityService.java](../src/main/java/io/github/secureevidence/vault/identity/IdentityService.java)
- Created: [src/main/java/io/github/secureevidence/vault/identity/Role.java](../src/main/java/io/github/secureevidence/vault/identity/Role.java)
- Created: [src/main/java/io/github/secureevidence/vault/identity/VaultPrincipal.java](../src/main/java/io/github/secureevidence/vault/identity/VaultPrincipal.java)
- Created: [src/main/resources/db/migration/V2__identity_and_cases.sql](../src/main/resources/db/migration/V2__identity_and_cases.sql)
