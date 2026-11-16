# Evidence lifecycle demo

For authentication, case creation/read/membership and evidence metadata browser acceptance with Secure cookies enabled, use
[`scripts/demo/frontend_auth.py`](../scripts/demo/frontend_auth.py) as described in
[the frontend guide](frontend.md#isolated-real-backend-acceptance). It uses its own
disposable environment, seeds one synthetic case through the CSRF-protected API,
and verifies form creation and membership grants, fresh-CSRF enforcement, exact
case/grant contracts, duplicates, authorization boundaries and account isolation.
The grant checks inspect real assignment/denial audit counts and scoped new-member
case access. Fixture-only SQL deactivation exercises real Basic 401 challenges on
reads, creation and grants. Stage 4A also seeds 53 READY and three unpublished
database-only synthetic acquisition fixtures through the existing constraints,
without files or ciphertext, then checks real metadata pagination, details,
manager/investigator/analyst/auditor access, ADMIN/cross-case/hidden-state denials,
opaque cursor case binding and metadata audit effects. Protected acquisition,
security, byte-read and custody snapshots must remain unchanged by metadata GETs.
The AUDITOR identity is provisioned offline and receives a real case grant through
the existing membership API. Stage 4B extends this harness with a small synthetic raw upload, a deliberately
lost response followed by explicit same-key replay, payload conflict, size/CSRF/role
denials, unchanged upstream Basic challenge, and private ciphertext/hash/audit
checks. Stage 4C adds fresh synthetic acquisition and real investigator/analyst browser downloads, role/case/inactive denials, exact plaintext and unchanged ciphertext/acquisition/custody checks, read auditing and deliberately interrupted delivery. It invokes no verification or custody workflow endpoint. See [download details](frontend-download.md).
Stage 4D additionally exercises all five verification outcomes, required audit
failure, fresh CSRF, account isolation and unchanged originals through the real
HTTPS interface. See [verification details](frontend-verification.md).
The lifecycle harness below remains a separate HTTP-only demonstration.

`scripts/demo/demo.py` runs the packaged application and calls its real HTTP APIs.
It uses generated accounts and a small synthetic file, never real credentials or
investigation data. No frontend, production configuration, application code or
database migration is changed.

## Prerequisites

- Java 21+, Python 3.11+ (standard library only), Maven Wrapper and Docker's Linux engine.
- Build and run on the host, under the same ordinary user. Administrator privileges
  are not required for the private-directory DACL operation.
- The local image `postgres:17.11-alpine`. Provision it explicitly if absent:
  `docker pull postgres:17.11-alpine`. The harness uses `--pull=never`.
- Free local ports and enough memory for PostgreSQL and Spring Boot. Both listeners
  bind to `127.0.0.1` on dynamically allocated ports.
- Ensure Docker has sufficient disk space on the operator's chosen storage drive.

Do not supply a `.env` file or production database settings. The harness creates its
own database and strips inherited application/JVM overrides from child processes.
Use a trusted checkout: the executable JAR and provisioning command are trusted code.

## Windows PowerShell

Run from the repository root in a normal host-user PowerShell, not under a separate
sandbox identity. Set `JAVA_HOME` to JDK 21 and verify the wrapper uses that JVM.
An optional Maven cache can be configured for your host; no drive letter is required.

```powershell
.\mvnw.cmd -version
$env:TEMP = Join-Path $PWD 'tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null

python -B -m unittest discover -s scripts/demo -p 'test_*.py' -v
python scripts/ci/checks.py verify
if ($LASTEXITCODE -ne 0) { throw 'Build verification failed' }

python scripts/demo/demo.py --java "$env:JAVA_HOME\bin\java.exe"
if ($LASTEXITCODE -ne 0) { throw 'Evidence demo failed; inspect the reported private diagnostics' }
```

The verification command executes full Maven `clean verify` and rejects missing,
failed or skipped baseline suites. A matching packaged JAR must exist before the
demo runs. `--jar <path>` can select another explicitly built artifact. Java 21+
is checked before the harness creates a container.

## Linux

With Java 21+, Python 3.11+, Docker access and the image available:

```bash
python3 -B -m unittest discover -s scripts/demo -p 'test_*.py' -v
python3 scripts/ci/checks.py verify
python3 scripts/demo/demo.py --java "$JAVA_HOME/bin/java"
```

Check each exit status (or use `set -e` in a script). Linux uses owner-only directory
mode 0700. The harness has not yet been executed on Linux; Windows acceptance does
not establish Linux behavior.

## What runs

1. Create a uniquely named, labelled PostgreSQL container with a tmpfs database,
   random bootstrap/migration/runtime passwords, and the existing read-only role
   bootstrap SQL. No named database volume or existing Compose project is used.
2. Run the supported offline, non-web provisioning command four times: initial
   ADMIN, two INVESTIGATOR identities and one AUDITOR. BCrypt hashing, provisioning
   audit and migrations remain application responsibilities. There is no identity
   provisioning HTTP endpoint.
3. Start Spring Boot with a new private storage directory and random AES-256 key.
   The key and credentials remain in process environments/memory; cookies, CSRF
   tokens and synthetic plaintext remain in memory. No credential file is written.
4. Authenticate and create a case as the first investigator, receiving its MANAGER
   grant. Check authentication, CSRF and case isolation, then upload synthetic bytes.
5. Confirm READY through metadata, compare the acquisition SHA-256 with the local
   digest, and require a VERIFIED integrity response. Upload responses contain
   acquisition facts, not an ingestion status; there is no invented status endpoint.
6. Demonstrate nonmember and ADMIN denial. Grant INVESTIGATOR membership to the
   second investigator and AUDITOR membership to the auditor through the case API.
   Check ordinary investigators cannot manage membership. Check auditor metadata
   access succeeds while download and verification remain denied.
7. Request custody transfer, confirm the original custodian remains responsible
   while PENDING, reject wrong-actor acceptance, and accept as the named recipient.
   Retry both commands exactly and require only three sequenced history events:
   INGESTED, TRANSFER_REQUESTED, TRANSFER_ACCEPTED. Check history continuation.
8. Download as both investigators and compare every byte with the original, check
   download security headers, and verify again after transfer. Original metadata
   must remain unchanged. Custody transfer does not revoke the first investigator's
   case-based byte access.
9. Read custody history through its API. Independently inspect required audit
   observations with explicitly labelled operator-only SELECTs in a read-only
   transaction using the restricted runtime database role inside this run's
   container. This is not an audit HTTP API or a bypass for lifecycle mutations.

Every unexpected HTTP status or failed security assertion produces a nonzero exit.
The client disables environment HTTP proxies and refuses redirects. It sends Basic
credentials on each authenticated request, keeps a separate cookie jar per identity,
and obtains the current CSRF token before every POST. Missing-CSRF probes deliberately
omit it and must receive 403. No assertion failure triggers an automatic retry.

## Actual HTTP contracts used

All `/api` routes require HTTP Basic. All POSTs require the session-bound CSRF token
returned by `/api/auth/csrf`, plus that client's cookie. Let `C` be a case UUID and
`E` be an evidence UUID.

| Method and route | Request and expected response |
| --- | --- |
| GET `/actuator/health` | Public aggregate `{status: UP}` only. |
| GET `/api/auth/me` | Identity `id`, `username`, `roles`. |
| GET `/api/auth/csrf` | `headerName`, `token`; retain session cookie privately. |
| POST `/api/cases` | JSON `title`, `description`; 201 case with server attribution/UUID/time. |
| GET `/api/cases`, `/api/cases/C` | Accessible case list or case detail; inaccessible detail 404. |
| POST `/api/cases/C/memberships` | JSON `userId`, `responsibility`; 201 membership. Explicit manager only. |
| POST `/api/cases/C/evidence` | Raw `application/octet-stream`; `X-Evidence-Filename` and UUID `Idempotency-Key`; 201 acquisition facts. |
| GET `/api/cases/C/evidence?limit=1` | `{items, nextCursor}` READY-only metadata page. |
| GET `/api/cases/C/evidence/E` | `id`, `originalFilename`, `receivedAt`, `submittedBy`, `byteCount`, `sha256`, `status`. |
| POST `/api/cases/C/evidence/E/verify` | No content required; `{outcome: VERIFIED}` on intact content. |
| GET `/api/cases/C/evidence/E/download` | Verified bytes as a no-store octet-stream attachment; `nosniff`. |
| GET `/api/cases/C/evidence/E/custody`, optional `?after=1` | `custodianId`, `version`, ordered `events`. Auditor may read history. |
| POST `/api/cases/C/evidence/E/custody/requests` | JSON `requestId`, `recipientId`, `expectedVersion: 0`, `reason`; 200 transfer with `state: PENDING`. |
| POST `/api/cases/C/evidence/E/custody/requests/R/accept` | JSON `expectedVersion: 1`, `reason`; 200 transfer with `state: ACCEPTED`. Recipient only. |

Unauthenticated or incorrect-credential GETs receive 401. Missing CSRF receives 403.
Nonmember/ADMIN byte and metadata routes, wrong-case evidence IDs, auditor byte
operations and wrong-actor custody acceptance receive 404. Membership management
without MANAGER authority receives 403. The script asserts each expected result.

See the feature reports for full contracts: [identities/cases](phase-1a.md),
[ingestion](phase-1b-1.md), [download/verification](phase-1b-2.md),
[custody](phase-1c.md), [metadata/pagination](evidence-metadata-discovery.md).

## Expected output and cleanup

The harness prints a private runtime directory and fixed PASS summaries for each
stage. Success ends with `PASS: complete real-HTTP lifecycle and all expected security
denials`, followed by cleanup observations, and exit code zero. It prints no evidence
contents, credentials, Authorization headers, tokens or keys.

On normal success/failure it terminates only its own Java server and stops only the
container located by this invocation's exact unique name and matching ownership label,
using its immutable ID for the stop command. A successful Docker enumeration must
confirm absence afterward. Inspection or communication errors report unconfirmed
cleanup with the run's container name. Container cleanup is attempted even if Java
shutdown fails; cleanup warnings are separate and preserve an original demo failure. Docker's
`--rm` discards that container and its tmpfs database. It does not reset Compose,
delete existing containers/volumes, or remove unrelated temporary directories.

Private logs and ciphertext remain under the printed `tmp/vault-demo-*` directory,
which is ignored by Git. Secrets are discarded, so this is not a recoverable retained
environment. Old diagnostic/probe directories are left untouched. Delete a retained
directory manually only after reviewing its exact resolved path, stopping its processes
and confirming it belongs to the intended completed run. No automatic recursive
workspace cleanup is provided.

A forced process/host termination can prevent cleanup. Inspect containers with
`docker ps --filter label=io.github.secureevidence.vault.demo`; inspect only name/ID
and labels, not environment secrets. Review the exact matching run before stopping
an orphan. Do not use Docker prune, volume deletion, or a database reset.

## Windows ACL behavior and troubleshooting

The helper constructs a fresh `DirectorySecurity`, protects its DACL from inheritance,
and adds one inheritable FullControl ALLOW entry for the current user. It calls
`DirectoryInfo.SetAccessControl` directly. Only Access rules are marked modified;
owner, group and audit sections are not set. Windows PowerShell 5.1 `Set-Acl` instead
expands the descriptor to All sections and its fallback can retain Audit when the
existing DACL is protected, unnecessarily requiring `SeSecurityPrivilege`.

The isolated Windows test confirmed DACL success under the normal host user,
unchanged owner/group, protected owner-only inheritance, denial to a separate sandbox
identity and acceptance by the application's unchanged permission validator. SACL
preservation was checked through the actual Access-only modification mask and .NET
persistence semantics. A direct before/after SACL comparison was not performed:
reading it requires a privilege absent from the normal user token.

ACL errors report only an allowlisted stage, exception type, HRESULT and optional
numeric Win32 code. Path creation, PowerShell launch/timeout and malformed diagnostic
output have fixed failure messages. Raw PowerShell output is never echoed. Do not
grant broad permissions, change parent-directory ACLs, change ownership or elevate
the application to bypass a failure.

- **Java version failure:** select the Java 21+ executable explicitly. The initial
  host PATH selected an older JVM; the harness now checks before database creation.
- **Private-directory denial from another identity:** run as the directory's runtime
  user. Denial to the separate sandbox identity is expected.
- **Provisioning/startup failure:** inspect only this run's private log locally.
  Never paste raw logs or dump environment variables; they can contain sensitive
  operational diagnostics. The harness prints only fixed failure messages.
- **Unexpected 403:** retain one cookie jar per identity and fetch the current CSRF
  token before every POST. The harness does this; it never disables CSRF or retries
  a failed assertion.
- **Unavailable Docker/image/ports:** resolve the prerequisite; do not target an
  existing database or delete a volume to make the demo pass.
- **Audit assertion failure:** investigate the specific run's application/database
  observations. Do not lower required audit floors or treat missing audit as success.

## Limits and browser integration

There is no general HTTP endpoint for querying security, ingestion, metadata-access,
byte-read or custody-operation audit tables. The custody endpoint exposes custody
events, not those audit tables. Adding an authorized audit-query API is separate
backend work; the demo does not invent one. There is no identity-management HTTP API,
membership removal API or report export. The HTTP lifecycle harness itself has no UI.

The React client integrates identity/CSRF, cases, membership grants, raw upload,
READY metadata, verification and download. Versioned custody APIs remain backend
only. Production TLS/edge hosting and identity lifecycle administration still need
deployment work. Secure cookies are disabled only in this isolated loopback HTTP
child process; real browser acceptance keeps them enabled over HTTPS.

READY and VERIFIED are different claims. Integrity checks are time-specific; metadata
access does not read bytes. Audit rows are append-only under runtime privileges,
not independent tamper evidence against a privileged database or host operator.
Startup ingestion recovery exists; coordinated disaster recovery and key recovery
remain operational limitations. Existing regression tests cover transfer
rejection, cancellation, expiry and concurrency; the demo exercises successful handover.

## Executed acceptance

Windows host acceptance on 2026-11-10 used Java 21.0.13, Python 3.15, Windows
PowerShell 5.1 and PostgreSQL 17.11-alpine. The isolated DACL checks and complete HTTP
lifecycle passed. All expected access denials, byte comparisons, history/retry checks
and operator audit assertions passed; the successful invocation exited zero and
stopped its own temporary container.

All 19 Python harness regressions passed. Fresh full Maven `clean verify` passed all
172 Java tests (24 unit/MVC, 148 integration), with zero failures, errors or skips;
the existing coverage/report gate passed. Redacted Git-history and worktree Gitleaks
checks passed. The initial JVM selection and cached CSRF token issues were corrected
in the harness; no application code, security configuration or V1-V8 migration changed.

Cleanup follow-up on 2026-11-11 passed all 29 code-only Python regressions
(including 10 cleanup tests), the complete Windows real-HTTP lifecycle, and
Gitleaks history/worktree checks. The demo exited zero after confirming container
absence. Java Maven verification was not repeated for this Python-only cleanup fix.

## Stage 4D verification acceptance

Run `python scripts/demo/frontend_auth.py --build-backend --java "<absolute JDK 21 java executable>"` after normal verification. The opt-in harness rebuilds clean committed backend inputs, records revision/digest provenance in its private runtime directory, and exercises all five integrity outcomes with fresh synthetic uploads. Existing process/container ownership checks govern cleanup. See [workflow and limitations](frontend-verification.md). The fault fixtures apply only to this disposable environment.
