# Security Model

Stage 5 connects [browser custody](frontend-custody.md) to the existing backend:
strict bounded schemas, exact HTTPS proxy routes, explicit Basic, fresh session
CSRF for each command, one mutation lock, account/route cancellation and explicit
same-attempt retries after uncertain acknowledgements. History is paginated and
audited without polling; inconsistent latest observations disable mutations.
Controls are hints, never authorization grants. Deadlines require matching backend
receipts and are unavailable from history after reload. Custody establishes no
physical possession or legal admissibility, and does not grant evidence-byte access.

Stage 4C adds the [frontend download workflow](frontend-download.md): exact authenticated GET, bounded response validation, temporary attachment handoff and account/route isolation. Existing backend investigator/analyst authorization, integrity checks and read auditing are unchanged. Exported files are outside vault access controls; browser handoff proves no durable receipt. Earlier stage-specific UI descriptions below are historical.

## Status and assets

[Evidence metadata discovery](evidence-metadata-discovery.md) exposes only READY acquisition metadata to active, role-compatible case investigators/managers, analysts and auditors. ADMIN remains excluded; AUDITOR has no byte access. Case-scoped keyset pages and details select explicit public DTO fields without storage or crypto access. Shared identity/membership locks and required append-only metadata audit commit precede successful responses. V8 adds only the index, hardened read/lock helper and separate audit table; V1-V7 and existing histories are preserved. Metadata filter/authentication/binding rejection auditing remains deliberately deferred as documented in the feature report.

Phase 1C implements [custody transfer controls](phase-1c.md): READY-only, current-custodian requests, named-recipient acceptance/rejection, requester cancellation, explicit expiry and case-authorized history. Per-evidence serialization and shared policy locks protect atomic custody/history/audit updates. ADMIN has no bypass. Runtime custody tables have no direct write grants; fixed-search-path transition functions enforce invariants. Custody remains separate from byte access.

Phase 1B.2 implements the [read controls](phase-1b-2.md): investigator/analyst case authorization, READY-only bounded retrieval, GCM and independent SHA-256 checks before release, CSRF-protected verification, no-store attachment responses, and append-only read/verification auditing. ADMIN and AUDITOR have no evidence-byte access. Acquisition and initial custody remain unchanged. Required pre-release auditing fails closed; unavailable post-write auditing emits a fixed alert because released bytes cannot be recalled. Filter rejection auditing is limited to syntactically valid evidence download/verify routes. Broader identity/filter monitoring remains planned.

Phase 1B.1 now implements authenticated acquisition, immutable digests, external-key AES-256-GCM, private encrypted storage and recoverable publication. See [implemented controls and limits](phase-1b-1.md) for resource bounds, AAD format, nonce reservations/budget, Windows durability limits, single-instance recovery and initial key management. Later protections below remain planned unless identified there as implemented.

This is the overall security contract. Implemented identity/case controls are documented in [phase-1a.md](phase-1a.md) and evidence acquisition controls in [phase-1b-1.md](phase-1b-1.md). Assets include original evidence, acquisition metadata, provenance statements, case membership, custody history, audit records, credentials, encryption keys and recoverable backups.

The vault preserves and checks bytes received at ingestion. It cannot establish the truth of submitted material, prove pre-ingestion collection procedures, guarantee legal admissibility, or prevent an authorized recipient from copying downloaded content.

## Threat actors and protection limits

| Actor | Assumed capability | Intended protection and limits |
| --- | --- | --- |
| Ordinary application user | Calls supported APIs with their own permissions. | Authorization and domain rules prevent access outside assigned cases and mutation of acquired originals or history. |
| Malicious authorized user | Manipulates requests, identifiers, filenames, metadata, timing, and permitted uploads. | Resource checks, validation, quotas, immutable acquisition records, and concurrency rules constrain abuse. The user can still submit misleading evidence or disclose legitimately downloaded bytes. |
| Storage attacker | Reads, replaces, deletes, or rolls back evidence files, without keys or database control. | AES-GCM protects content confidentiality under correct key/nonce handling; tag and trusted-digest checks detect invalid changes when checked. Missing objects are detectable, but availability is not guaranteed. Sizes and access patterns may remain visible. |
| Database attacker | Reads or rewrites metadata, permissions, digests, and histories, possibly as database owner. | Runtime privilege restrictions constrain limited credentials only. A privileged attacker can change authorization, forge baselines/history, or enable access through the application. Encryption keys are not stored in the database, but encryption alone does not prevent this application-mediated attack. Independent protected references are needed for stronger detection. |
| Compromised host or application | Controls execution, process memory, credentials, and local verification outputs. | Local controls cannot guarantee secrecy, correct authorization, or truthful verification. Keys and plaintext may be exposed. Independently held checkpoints/backups can support later investigation, not make the compromised service trustworthy. |

An unauthenticated network attacker is additionally constrained by authentication, TLS, input limits, and endpoint policy. Combined storage/database compromise exceeds the storage-only guarantee. Role-based administration is not equivalent to database or operating-system administration.

## Trust boundaries

- Client to API: all input and provenance claims are untrusted. Apply authentication, bounded validation, resource limits, and transport protection.
- Principal to case/evidence: possession of an identifier or global role is not authorization. Enforce case-scoped policy on every route and service operation.
- Application to database: parameterized persistence, constraints, least privilege, and separate migration credentials. The database remains a trusted source of policy and acquisition baselines in Phase 1.
- Application to filesystem: opaque names, protected directories, exclusive creation, encrypted staging, no public serving, and no in-place original replacement.
- Application to keys: external provisioning, restricted access, explicit key versions, no secret logging or repository storage.
- Application to logs, reports, and backups: these can contain sensitive metadata and need access control, retention, and protected transport/storage.
- Application to operator/host: the initial deployment trusts its runtime and privileged operators. Stronger independently verifiable claims require an external trust anchor.

## Authorization model

Default deny. Require an active authenticated identity, a permitted operation, and relevant active CaseMembership. Global roles bound eligible operations; case grants scope those operations. Services enforce policy even if called without an HTTP controller.

| Role | Intended scope |
| --- | --- |
| ADMIN | Required first identity for offline provisioning; no identity-administration HTTP API or implicit case, evidence-byte, or custody authority. |
| INVESTIGATOR | Create a case and receive its initial management membership; ingest/retrieve and manage assignments only where explicitly granted. Transfer requests additionally require current custody. |
| ANALYST | Read and verify assigned case evidence where granted; cannot rewrite originals or assume custody merely by reading. |
| AUDITOR | Read authorized acquisition metadata and audit/custody histories with an explicit compatible case grant; no evidence-byte access or authority to change records. |

Membership management requires a case-management grant and cannot grant capabilities outside the grantor's delegated scope. Initial provisioning must not permit public self-assignment. An identity administrator able to reset credentials or assign privileged roles remains security-sensitive; administrative actions are audited and not treated as independent adversary-resistant controls.

Membership grants now retain PostgreSQL SHARE locks on actor/target identities (UUID order), then the actor's case membership, after the existing case advisory lock and through grant/audit commit. Privileged single-row revocation, deactivation and role/responsibility UPDATEs serialize with that final locked policy decision. Runtime mutation privileges remain unchanged through V7's read/lock-only helper. Privileged multi-row maintenance must quiesce/drain policy-sensitive traffic until a common ordering protocol covers existing custody/read helpers; see the [database mutation contract and regression report](membership-authorization-concurrency.md).

Apply equivalent checks to lists, search results, metadata, histories, downloads, verification, exports, and transfer acceptance. Recheck authorization when committing an ingestion or transfer. Revocation prevents subsequent operations; it cannot recall already delivered bytes. Phase 1A uses HTTP Basic without session authentication, retained browser CSRF protection, and explicit offline provisioning; see [phase-1a.md](phase-1a.md) for TLS requirements and limitations.

The [frontend authentication client](frontend.md) sends explicit Basic credentials
from private application memory and requires identity plus CSRF bootstrap before
showing protected routes. It persists neither credentials nor CSRF tokens. Trusted
same-origin HTTPS preserves the separate Secure/HttpOnly/SameSite=Strict CSRF
cookie. Client route guards grant no server authorization. Local sign-out clears
application state and cancels pending requests; it cannot invalidate server
credentials, clear browser-managed Basic authentication caches or undo accepted
operations. Case creation uses a fresh CSRF token and session cookie for each POST, alongside
explicit Basic credentials. Only a validated 201 permits navigation. Ambiguous
POST outcomes are never retried automatically; sign-out cannot undo accepted
operations. Case membership grants use the same fresh-CSRF/private Basic client,
require explicit submission and a validated matching 201, and reject stale results
after sign-out/account switching. Their grantor must be an active INVESTIGATOR
with active MANAGER membership in that case; ADMIN has no bypass. Existing records
cannot be updated or reactivated by this grant operation. Uncertain grant outcomes
warn that access may already exist and are never retried automatically. The frontend
does not expose a roster or user directory. Stage 4A adds only case-scoped evidence
metadata GETs with runtime DTO validation, opaque case-bound pagination and
snapshot/unmount guards. INVESTIGATOR, ANALYST and AUDITOR need compatible active
case memberships; ADMIN has no bypass. Concealed 404s disclose neither existence
nor permission details. Filenames remain untrusted display text, and READY means
publication rather than verified integrity. Browser-managed credentials are omitted
on metadata reads; no storage paths, crypto internals, bytes or previews are
rendered. Stage 4B adds only raw case-scoped upload with exact receipt validation and explicit
same-file, same-user/case idempotency-key retry. Fresh CSRF/session handling and
backend-only investigator authorization remain authoritative. Uncertain ingestion
can finish after client cancellation; no automatic retry or browser persistence
is used. Upload acknowledgement is not independent verification. Download and
explicit verification are implemented; browser custody integration remains deferred. To prevent
native browser Basic dialogs on cookie-bearing calls, the trusted development
UI proxy removes WWW-Authenticate only from explicit Basic GET /api/auth/csrf
and exact POST /api/cases, POST /api/cases/{UUID}/memberships and
POST /api/cases/{UUID}/evidence and POST /api/cases/{UUID}/evidence/{UUID}/verify 401 responses,
retaining the denial and backend checks. Other paths/methods/statuses and
case/identity read challenges retain their existing behavior.
Production hosting needs equivalent narrow handling or a reviewed replacement
authentication design; this development proxy is not production hosting.

## Evidence integrity and history guarantees

- SHA-256 records the digest of the plaintext bytes actually acquired. Verification compares against that preserved baseline; hashing does not establish source authenticity.
- AES-GCM authenticates encrypted content under a secret key with correct nonce handling. Bind immutable evidence identity and format metadata as authenticated additional data using a versioned encoding. It does not prove collector honesty or protect a compromised runtime.
- Application operations never replace acquired originals. General annotation/correction workflows are not implemented; future corrections must preserve earlier statements. Storage and database protections are layered controls, not absolute immutability against privileged operators.
- Phase 1 audit and custody histories are append-only for application users and constrained runtime credentials. They are not independently tamper-evident against a database owner.
- A later hash chain can reveal inconsistent modifications relative to a trusted reference. An attacker rewriting an entire unkeyed chain can recompute it; truncation and rollback require an independently retained checkpoint including sequence and chain head. Checkpoint interval defines an exposure window. A signing key on the compromised host is not an independent trust anchor.
- Integrity observations have a timestamp and outcome. No continuous-detection claim is made. Verification failures block release and preserve evidence for investigation; missing bytes and lost keys may prevent recovery.

## Encryption and key assumptions

Use standard Java cryptographic APIs and AES-GCM, not custom cryptographic algorithms. Encrypt evidence from Phase 1, including durable staging. Keep database credentials and encryption keys separate. Metadata in PostgreSQL is not covered by evidence-file encryption and requires its own access and deployment protections.

Provision keys externally through environment configuration or an appropriate secret provider; use a restricted secret provider for production where available. Never commit keys, credentials, plaintext evidence, or real secrets in examples. Fail closed if required keys or cryptographic configuration are unavailable.

Every object records a non-secret key identifier and format version. Nonces must never repeat under the same key; use a reviewed generation/allocation policy with usage limits and restart/restore behavior. Fresh encryption retries require fresh nonces. Authentication tags must be validated before plaintext release.

Only one active environment key is implemented; there is no historical-key registry
or rotation command. A future rotation design must retain old keys for retrieval
and preserve original ciphertext. It must not silently rewrite evidence.

Back up keys separately with controlled recovery access. Loss of necessary keys
is loss of availability. Versioned encoding, authenticated metadata and nonce
budgets are implemented in [the acquisition protocol](phase-1b-1.md). A production
key provider, recovery authority and rotation procedures remain future work.

## Operational assumptions

- TLS protects all non-local client connections; deployment must configure trusted proxy boundaries and appropriate database transport protection.
- Run with least OS privilege and private storage directories. Docker is packaging, not protection against a compromised host.
- Treat uploaded bytes as potentially malicious. Do not execute, extract, index, or render them automatically. If scanning is added, it must not mutate or automatically delete original evidence.
- Enforce upload, request, memory, concurrency, disk, and rate budgets. Disable unintended framework plaintext upload spooling. Phase 1 verification must fit its explicit bounded-memory budget.
- Persist required audit events before protected mutations or evidence release can succeed. If recording a denial fails, retain the denial and emit an operational alert; never grant access as fallback. Redact secrets and evidence content from logs; bound and encode attacker-controlled values.
- Restrict debug endpoints and diagnostic dumps. Sensitive memory may reach swap or crash dumps; deployment must control these artifacts and make no guaranteed-memory-erasure claim.
- Back up database, ciphertext, and required key versions with coordinated recovery procedures. Test restoration and verify restored evidence; backups alone do not establish authenticity.
- Monitor missing objects, verification failures, stale ingestion attempts, failed logins, and audit failures. Use controlled UTC clocks, but rely on sequences/transactions for ordering.
- Use dependency and secret scanning, early CI, and security regression tests. Do not weaken controls to make tests pass.
- Retention, deletion, legal hold, independent checkpoint storage, and disaster recovery objectives require explicit policy. No deletion workflow is in Phase 1.

## Deployment requirements for availability

The vault limits body sizes and concurrent evidence operations itself, but some limits
belong at the edge: a reverse proxy or gateway in front of it. They are required wherever
untrusted clients can reach the service, and this repository does not provide them. Allow
traffic to the backend only through the edge, or these limits can be bypassed.

| Required at the edge | Why |
| --- | --- |
| Rate limits on all `/api` routes, per client and overall across all clients, with stricter limits on failed sign-ins | Sign-in is not kept in a session, so the password is checked again with deliberately slow BCrypt each time a request is authenticated. The application has no lockout or rate limit of its own. Edge limits protect CPU capacity and slow down password guessing. Many clients together can get around per-client limits, so an overall limit is needed too. |
| Per-client limits and a separate overall limit for requests without credentials, especially to evidence download and verification routes | The vault audits authentication, CSRF and access refusals on those routes, even without a signed-in user. Each audit record needs a database connection and storage that the application cannot free, however many clients the requests come from. A separate overall limit keeps anonymous traffic from using up the limit for signed-in users. |
| Overall deadlines for receiving a request and delivering a response, not only idle timeouts, and a connection limit per client | Uploads share a small number of slots across all cases (two by default). Downloads and verifications share a separate pool (also two by default). An upload or download by an authorized user keeps its slot until the transfer ends, even on a slow connection. While all slots in a pool are in use, further requests for those operations receive 503. |

When configuring these limits:

- Do not reduce load by dropping audit records in the application. A missing record is worse
  for an evidence system than a refused request, so excess traffic must be stopped earlier.
  Requests refused at the edge never reach the vault's audit, so keep the edge logs, without
  Authorization headers.
- Monitor the size of `evidence_read_event`, database disk space, the rate of 401, 403 and
  503 responses, and the edge's own refusals.
- Set deadlines that still allow the largest transfers on the slowest supported connection.
  Downloads can be up to 16 MiB even when the upload limit is lower.
- Check how the proxy buffers request and response bodies. Buffering to disk would leave
  plaintext evidence outside the vault's encrypted storage. Disable it and rely on the
  deadlines above, or keep buffers in memory with a size and concurrency limit.
- Choose values by testing the real deployment. No specific values have been validated here.

## Stage 4D frontend verification boundary

The [verification control](frontend-verification.md) obtains fresh authenticated CSRF for every explicit empty POST. The unchanged backend retains authorization, AES-GCM/SHA-256 checks, final membership rechecking and required auditing. A positive observation is time-specific and does not establish provenance or continuing integrity. Unknown, malformed, stale, cancelled and ambiguous responses produce no confirmed observation; explicit retries create new audited operations.

## Resolved security findings

Two availability findings, identified in December 2026 during follow-up work on an
internal security review, are fixed. Both let a client without credentials exhaust the
application's memory. They affect availability only; neither gives access to evidence,
credentials or case data.

Memory measurements used a small local test application with the real
`SecurityConfiguration` and the packaged library versions, but no database. The
heap was limited to 128 or 256 MB to make failures quick to reproduce. Request
counts show the effect on that setup; they are not production capacity figures.

### H1: form bodies buffered before authentication

- **Found:** Spring Boot's default `FormContentFilter` runs before the security filters
  and read whole PUT, PATCH and DELETE form bodies into memory without a limit. For form
  POSTs without a CSRF token header, the CSRF check also made Tomcat parse up to 2 MB
  each before authentication.
- **Measured (256 MB heap):** one anonymous 300 MB form PUT caused an out-of-memory
  error. With that filter disabled, 150 slow anonymous form POSTs still did. With the
  settings from #22, the same requests were refused without a memory error.
- **Fixed in #22:** the filter is disabled (`spring.mvc.formcontent.filter.enabled`) and
  form POST parsing is capped at 1 KB (`server.tomcat.max-http-form-post-size`). No
  endpoint reads form data. The same change limits JSON bodies to 64 KiB; see
  [phase-1a.md](phase-1a.md).
- **Tests:** `anonymousFormBodyIsRefusedWithoutWaitingForIt` sends headers for a large form
  but almost no body, and requires a 403 (PUT, PATCH, DELETE) or 413 (POST) within
  5 seconds. All four cases timed out before the fix.

### H2: sessions created for anonymous requests

- **Found:** the default request cache saved most denied anonymous GETs outside `/api` in
  a new session. Any POST without a CSRF token also created a session to hold a new
  token, before authentication. Sessions expire after 15 minutes of inactivity and had
  no count limit.
- **Measured before the fix:** 7,104 anonymous GETs with long query strings caused an
  out-of-memory error in 24 seconds (128 MB heap). POSTs without a token created 58,575
  sessions in 35 seconds (256 MB heap), without a failure in that run.
- **Measured after the fix (128 MB heap):** 107,069 such GETs and 129,695 POSTs without a
  token, each in 35 seconds, created no sessions and caused no errors.
- **Fixed in #23:** `AuthenticatedCsrfTokenRepository` stores a CSRF token only for an
  authenticated request, and the default filter chain no longer uses a request cache.
  CSRF protection stays enabled; the API contract and session cookie settings are
  unchanged.
- **Tests:** `anonymousRequestsDoNotCreateSessions` and
  `validCredentialsWithoutCsrfTokenAreRejectedWithoutSession` failed before the fix.
  `csrfTokenIsAcceptedOnlyOnce`, `csrfTokenIsStoredOnlyForAuthenticatedRequests` and
  `clearingCsrfTokenReachesSessionWithoutAuthentication` guard the token rules.

These fixes do not replace limits on request rate, concurrency and slow clients, which
remain deployment requirements.
