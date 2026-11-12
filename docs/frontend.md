# Frontend authentication

Milestone 2 connects the React + TypeScript + Vite interface to the existing
Spring Boot identity and CSRF endpoints. Only authentication is integrated.
Business pages remain explicitly labelled previews: no case discovery, file
selection, evidence requests, mutations, sample records, or invented metrics.
Backend code, security configuration, database migrations and dependencies are unchanged.

## Runtime and installation

Use Node **24.22.0** and npm **11.19.1** (the locally available versions).
The project accepts Node 24.22 or later within major 24 and enforces this through
`engine-strict`. The lockfile records the exact resolved dependency graph.

From the repository root in Windows PowerShell:

```powershell
node --version
npm.cmd --version
Set-Location frontend
npm.cmd ci --cache ../tmp/npm-cache
$env:VAULT_DEV_TLS_CERT = 'C:\local-tls\vault-127.0.0.1.pem'
$env:VAULT_DEV_TLS_KEY = 'C:\local-tls\vault-127.0.0.1.key'
npm.cmd run dev
```

Use `npm.cmd` because PowerShell execution policy may block the `npm.ps1` shim;
no execution-policy change is needed. On other shells use `npm` in place of
`npm.cmd`, after changing into `frontend/`.

Obtain a development certificate trusted by your browser with IP SAN `127.0.0.1`;
the paths above are placeholders for files outside this repository and outside
Vite's filesystem allowlist. Trust setup is an operator action. No certificate,
private key or CA is shipped or installed by this application. Set both paths or
neither; incomplete configuration fails startup. These are server-only variables,
not `VITE_*` variables. Build does not require a certificate.

Open **https://127.0.0.1:5173/** with the real backend bound to
**http://127.0.0.1:8080** on the same host. The loopback hop is development-only;
the browser uses HTTPS and receives the backend's Secure cookie unchanged. Keep
`SESSION_COOKIE_SECURE=true` (the default). Do not use a certificate-warning bypass
for interactive credential entry. Without certificates, the HTTP shell can be
viewed but credential fields and sign-in are disabled. Stop the server with Ctrl+C.
Port conflicts fail instead of selecting another port. Do not expose either server
to a network or pass `--host 0.0.0.0`.

## Verification commands

From `frontend/`:

```powershell
npm.cmd run typecheck
npm.cmd run build
npm.cmd run lint
npm.cmd test
npm.cmd audit --cache ../tmp/npm-cache
python ../scripts/ci/frontend_reports.py
npm.cmd run preview
```

Preview serves the production build at **http://127.0.0.1:4173/**; it has no API
proxy and sign-in is disabled over HTTP. Stop it with Ctrl+C. `npm test` runs Node
authentication-client/proxy tests followed by Playwright checks against a local
HTTPS server it starts and stops itself. Leave port 5173 free before testing.
The test harness requires OpenSSL (Git for Windows' bundled executable or `openssl`
on PATH). It generates a one-day self-signed test certificate under ignored `tmp/`.
Only the isolated automated test context ignores its trust error; interactive
development has no TLS-validation bypass. Tests use the **Google Chrome** channel; Chrome
must be installed. CI instead installs version-matched Chromium and its Ubuntu
dependencies using Playwright, and selects it when `CI` is set. No browser binary
is downloaded by the local commands above. Ignored XML/JSON reports support a
fail-closed CI check requiring each of ten named browser tests in both desktop and
mobile projects, with one passing execution per combination, plus all 21 named
Node test file/name identities exactly once. Missing, duplicate, unrelated,
incomplete, skipped or failed Node results are rejected. The gate checks the
actual Node 24 JUnit structure, normalizing Windows and Ubuntu file separators.
Focused browser tests are
forbidden locally and in CI. Missing, duplicate, skipped, failed or incomplete
results are rejected; raw reports are not uploaded. Browser
checks run at 1440x1000 and 390x844, cover every route with axe WCAG A/AA checks,
direct entry/reload, breadcrumbs, history, keyboard focus, mobile dialog behavior,
authentication/CSRF bootstrap, safe failures, local sign-out, absence of credential
persistence, and denied proxy methods/paths/hosts/origins. API responses in `npm test`
are mocked; this does not prove a real Spring Boot integration. Automated
accessibility checks do not replace a full assistive-technology review.

Screenshots, video, and Playwright traces are disabled. Generated `node_modules/`,
`dist/`, reports, and temporary npm cache are ignored. Do not commit them.

## Routes

| Route | Preview |
| --- | --- |
| `/login` | Accessible real login; redirects to dashboard when authenticated |
| `/` | Dashboard; informational workflow, no live statistics |
| `/cases` | Case discovery |
| `/cases/new` | Case creation |
| `/cases/:caseId` | Case details |
| `/cases/:caseId/membership` | Additive membership grant |
| `/cases/:caseId/evidence` | Evidence discovery |
| `/cases/:caseId/evidence/upload` | Upload; no file input |
| `/cases/:caseId/evidence/:evidenceId` | Evidence details |
| `/cases/:caseId/evidence/:evidenceId/custody` | Chain of custody |
| `/security` | Static security information and limitations |
| Any unmatched route | Not-found page |

All routes other than `/login`, including unknown routes, require an authenticated
in-memory context. Direct entry redirects to `/login` using replace navigation;
successful sign-in goes to `/`. An authenticated context is established only after
both identity and CSRF bootstrap succeed. Refresh requires credentials again and
makes no automatic authentication request, even when a session cookie exists.
Contextual routes can be navigated with identifiers in the address. Rendering
a route proves neither resource existence nor authorization. No example resource
identifiers are presented as real records. Future hosting must provide SPA fallback
for frontend routes while keeping API errors out of that fallback. The existing
Spring security configuration does not serve the SPA.

## Structure and design

`src/app/` owns route definitions, shell, navigation, and mobile dialog.
`src/auth/client.ts` owns a private Basic header, immutable identity snapshot,
request cancellation, safe errors and fresh-CSRF request infrastructure.
`src/auth/Login.tsx` collects credentials in uncontrolled form fields, clears the
password immediately on submission (including failures), and never places it in
React state. Errors have an alert role and receive keyboard focus.
`src/features/Page.tsx` holds the small placeholder page set; split into domain
features as integration adds behavior. `src/components/States.tsx` provides loading,
empty, error, and unavailable components. Loading/error states are reusable but are
not displayed as fake live failures in the disconnected preview.

CSS variables in `src/styles/tokens.css` define dark surfaces, readable text, blue
accents, focus and semantic colors. System fonts avoid third-party requests.
The sidebar becomes a native modal navigation dialog below 900px. Keyboard users
get a skip link, route-heading focus, visible focus indicators, modal focus trapping,
Escape dismissal, and focus restoration. Layouts collapse to one column on small
screens; reduced-motion preferences are respected. Connection and placeholder
states use explicit text rather than color alone.

## Development security boundary

The development and preview servers bind to `127.0.0.1`, use fixed ports, disable
CORS, and restrict allowed hosts. Vite's filesystem allowlist contains only
`frontend/`; it does not expose the repository root or evidence storage. No secrets
belong in `VITE_*` variables, which would be bundled into browser code.

The development proxy retains the fixed target **http://127.0.0.1:8080**. It allows
only GET requests to `/api/auth/me`, `/api/auth/csrf`, `/api/cases`, UUID-qualified
case/evidence metadata routes, evidence download/custody routes, and exactly
`/actuator/health`. Query parameters are forwarded without changing the target.
All other `/api` and `/actuator` requests, including every mutation, are rejected
locally with 404. There is no configurable remote target, wildcard CORS, WebSocket
proxy, cookie rewriting, or TLS-validation bypass. The interface does not invoke
business routes in Milestone 2. No proxy expansion was needed because the two
existing authentication endpoints were already allowed. Mutations remain denied.

Vite skips its built-in allowed-host check under HTTPS. Explicit middleware enforces
`127.0.0.1:5173` Host/HTTP2 authority and, when present, the exact local Origin on
development requests and WebSocket upgrades. Preview separately enforces its HTTP
origin and port. Cross-origin requests are rejected without permissive CORS. See
[Vite's HTTPS and host behavior](https://vite.dev/config/server-options).
Local proxy policy and route protection are defense in depth; backend authorization
remains mandatory on every request. Production same-origin HTTPS hosting and SPA
fallback require a separate deployment design; Vite preview is not that deployment.

## Browser authentication and CSRF contract

- `GET /api/auth/me`: explicit `Authorization: Basic ...` on every call; identity
  `{id, username, roles: [{authority: "ROLE_INVESTIGATOR"}]}`. The UI validates and
  displays only ADMIN, INVESTIGATOR, ANALYST and AUDITOR roles. This cookie-free
  identity probe uses `credentials: omit` to prevent a 401 challenge from taking
  over the login form with browser-managed authentication. Its explicit
  Authorization header is still sent. All requests retain same-origin mode.
- `GET /api/auth/csrf`: explicit Basic plus `credentials: same-origin`; expects
  `{headerName: "X-CSRF-TOKEN", token}` and retains the HttpOnly session cookie
  through the browser. Backend sessions contain CSRF state, not authentication.
- Requests use same-origin mode, no-store caching, no referrer and redirect rejection.
  No credentials or CSRF tokens go into URLs, storage, logs or observable client
  state. Backend error bodies are never displayed. 401 clears the local context;
  403 reports a fixed denial; network/5xx errors use a fixed unavailable message.
- Future `authentication.request` commands fetch a current token before each unsafe
  call and send it with the session cookie. They never automatically retry a token
  failure, 403, 5xx or ambiguous network failure. No business workflow uses this
  infrastructure yet, and the development proxy still denies mutations.
- The default backend cookie is Secure, HttpOnly, SameSite=Strict with a 15-minute
  idle session timeout. Tokens stay transient in request scope; none are persisted.
  Loss of the CSRF session requires a fresh token, not a production security change.

## Local sign-out and limitations

**Local sign-out** clears the private Basic header and identity, aborts outstanding
authenticated requests and advances the client generation. Responses and response
bodies from an old context cannot restore an identity or clear a newer account.
The login page is shown immediately. `pagehide` also clears the context to avoid
retaining it through the browser back/forward cache. Future domain state must be
cleared or scoped to that same context when workflows are implemented.

There is no invented server logout endpoint. Local sign-out does not revoke or
invalidate server credentials, clear the browser's internal Basic authentication
cache, erase the shared HttpOnly CSRF cookie, sign out other tabs, or recall requests
already accepted by the server. The backend sends `WWW-Authenticate: Basic` on 401;
native prompts/cache behavior can vary by browser. Explicit application headers do
not provide control of that browser-managed cache. There is no automatic sign-in.

The application writes no credentials to localStorage, sessionStorage, IndexedDB,
cookies or URLs. Browser password-manager settings, extensions, developer tools,
process-memory inspection and same-origin script compromise remain outside this
guarantee. JavaScript strings cannot be reliably zeroized. HTTPS protects transport,
not a compromised browser. An inactivity lock is deferred; close/refresh or use
local sign-out when leaving the workstation.

## Isolated real-backend acceptance

With the prerequisites in [the demo guide](demo.md), the built JAR, Node/frontend
dependencies, OpenSSL, Docker, the cached PostgreSQL image and free ports 8080/5173:

```powershell
python scripts/demo/frontend_auth.py --java 'C:\Program Files\Eclipse Adoptium\jdk-21.0.13.9-hotspot\bin\java.exe'
```

Run this as the ordinary host user (the private-directory owner). It uses the
existing offline provisioning path and disposable tmpfs PostgreSQL fixture with
generated ADMIN/INVESTIGATOR identities. Passwords pass to the browser subprocess
through a private pipe, never argv or files. It starts the unmodified backend with
Secure cookies enabled and the real HTTPS Vite proxy. No case, evidence or custody
workflow runs. The isolated browser has no persistent profile, traces, screenshots
or video. This test alone accepts its ephemeral self-signed certificate; it does
not install trust or modify browser/OS security settings.

The harness checks real invalid-credential 401 handling, identity/roles, Secure,
HttpOnly and Strict cookie flags, replacement after CSRF session-cookie loss,
local sign-out, switching identities and refresh requiring credentials. It owns
and stops only its own processes/container, using the existing ownership-checked
container cleanup. Before releasing the private input pipe, Python contains the
browser runner in a Windows Job Object (with kill-on-close) or runs it in a
dedicated forked Linux subreaper. The Linux supervisor starts with no children;
the Java server and any pre-existing caller children remain outside its ownership.
It requires one thread and default child-wait semantics, including clearing
auto-reap flags. All of its subsequent children and adopted orphans belong to the
test branch, even when browser children detach or reparent.

Linux `/proc` enumeration is used only to discover direct-child candidates. Before
signalling, `waitid(P_PIDFD, ..., WNOWAIT)` must confirm that the PID handle refers
to this supervisor's child, with ancestry/birth-time checks as an extra guard.
Stopping parents causes surviving descendants to be adopted and checked in turn.
An empty traversal cannot prove
termination. Only `waitid(P_ALL, WEXITED | WNOHANG | __WALL)` reporting `ECHILD`
permits cleanup success. `None` means children still exist; returned exit records
are reaped before checking again. `__WALL` includes non-SIGCHLD clone children.
The supervisor verifies this before sending a successful result over its private,
non-inheritable pipe, and the caller also requires its clean exit. Failure,
timeout, malformed results or uncertain termination produce failure. See the
[kernel wait semantics](https://man7.org/linux/man-pages/man2/waitpid.2.html) and
[subreaper ownership](https://man7.org/linux/man-pages/man2/PR_SET_CHILD_SUBREAPER.2const.html).

Both platforms verify termination on normal completion, timeout and errors.
Unsupported platforms or missing kernel facilities fail closed. Linux requires
CPython fork/waitid, Linux 5.4+ PID-handle waiting, subreaper support and readable
process metadata. No
privileged cgroup setup, external process-management dependency or name/port-based
termination is used. The brief retry backoff and cleanup deadline affect pacing
and failure bounds; they do not establish the termination proof.

JavaScript requests shutdown through its exact frontend child's IPC channel and
requires a successful exit. Browser-close failures do not skip frontend shutdown;
shutdown errors/timeouts are reported using fixed messages. Python independently
terminates and verifies the entire owned tree. It never searches for processes by
name or port. The existing Java/container cleanup still runs after browser failure.
The runner strips Node preload/coverage and driver-debug environment overrides.
Captured browser/driver output is never persisted: `browser.log` contains only a
fixed pass/fail summary with an allowlisted failure stage. The input gate uses a
non-newline byte, avoiding Windows text-pipe newline translation.
The cleanup regressions run in existing Python CI discovery, including native
orphan/timeout tests that require a separately created process to remain alive.
Ignored private diagnostics and synthetic certificate material
may remain under `tmp/` after forced Windows process termination. No retained
credentials, real evidence or persistent database is used.

## Executed milestone 2 validation

Linux race correction on 2026-11-12: all 76 existing/extended Python CI tests passed
on Windows, including 32 cleanup tests. The Ubuntu WSL cleanup suite passed all
34 tests, with two Linux-only live-kernel cases: an actual fork and adoption
during deliberately stale enumeration, and a negative control restoring the old
empty-snapshot success condition. The latter is rejected by an independent
kernel-state assertion and cleans its synthetic descendants. Both platforms also
verify that an outside fixture process remains alive. Regressions cover kernel
wait failures, pre-existing-child rejection, clone-child flags, PID-handle child
ownership, empty enumeration, malformed supervisor results and bounded timeout/
termination failures. `git diff --check` passed.

The final correction changes only process management, its Python regressions and
this documentation (plus the local ignored plan). Windows Job Object code is
unchanged. Authentication, backend code, migrations, dependencies and CI workflows
are unchanged. Earlier frontend, Java and real HTTPS authentication results below
remain their previous baseline; they were not rerun for this Linux-only correction.
The positive guarantee assumes a functioning trusted kernel and this controlled,
single-threaded supervisor. Permission/API failures and deadline expiry fail
acceptance; they do not assert termination. External SIGKILL, host failure or a
compromised host can interrupt cleanup and leave processes or ignored diagnostics.
GitHub-hosted Ubuntu execution remains pending; Ubuntu WSL is the executed Linux
environment.

Final security-review corrections on 2026-11-12 passed all 63 Python CI regressions:
23 existing CI checks, 21 report-gate tests, and 19 cleanup tests. The cleanup suite
also passed separately in Ubuntu WSL, including native orphan/timeout cases that
preserve another process. All 21 Node tests (including six JavaScript cleanup
regressions), 20 mocked desktop/mobile browser tests and the actual report gate
passed. Typecheck, lint, build, npm audit (zero vulnerabilities) and whitespace
checks passed. A restricted Windows test run completed its cases but stalled at
Playwright teardown; only its verified test trees were stopped, and the full
host-user rerun completed successfully.

Real Windows Chrome HTTPS/backend acceptance was rerun with verified process-tree
cleanup and passed. Its isolated container was confirmed absent afterward.
The first handshake attempt exposed Windows newline translation; the corrected
non-newline gate passed a native Node check and the complete real acceptance.
The 172-test Java result below remains the prior backend baseline; Java code,
migrations, dependencies and workflows were not changed or redundantly rerun for
these harness/report corrections. Native Ubuntu cleanup is verified in WSL;
GitHub-hosted Ubuntu execution remains pending. Forced termination of the Python
supervisor or host can still interrupt Linux cleanup and retain ignored diagnostics.

Initial milestone acceptance:

Windows acceptance on 2026-11-12 passed typecheck, lint, production build, all 15
Node client/proxy tests, all 20 mocked desktop/mobile browser tests, 17 frontend
report-gate regressions and the gate against the actual reports. npm audit reported
zero vulnerabilities. `git diff --check` passed. No dependency upgrade was needed.

Separately, real Chrome acceptance passed through the HTTPS proxy to the unmodified
Spring Boot application with Secure cookies enabled and disposable PostgreSQL
17.11-alpine. An initial real 401 Basic challenge blocked the login flow when
browser-managed credentials were enabled on `/me`; the identity probe now omits
those credentials while retaining the explicit Authorization header. The real
invalid-credential test and a mocked challenge-header regression pass. Cookie
attributes, CSRF renewal after cookie loss, local sign-out, account switching and
refresh were verified. Each disposable run confirmed removal of its own container.
No real mutation was exercised by this browser test.

The existing full Maven `clean verify` and coverage/report gate passed all 172
Java tests (24 unit/MVC, 148 integration), with zero failures, errors or skips.
No backend Java source, migration or CI workflow changed. These Windows/Chrome
results do not establish Firefox, Safari, hosted Linux CI or production hosting
behavior. Direct API browsing and later cookie-bearing 401 challenges may still
invoke browser-managed Basic UI/cache behavior; local sign-out cannot control it.

## Temporary minimatch override

`package.json` globally overrides minimatch to **11.0.1** to address
[GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249).
Three parent-scoped overrides caused npm 11.19.1 to retain invalid nested 10.2.6
copies despite recognizing the replacement requirement. One shared override removed
both copies without deleting the lockfile or dependency directory. This behavior is
consistent with [npm issue #10137](https://github.com/npm/cli/issues/10137), though
that report is not an identical reproduction.

Successful verification used Node 24.22.0, npm 11.19.1, ESLint 10.14.0,
@eslint/config-array 0.23.5, typescript-eslint and
@typescript-eslint/typescript-estree 8.72.2, and minimatch 11.0.1. Typecheck, lint,
build, browser/accessibility tests and audit passed. The override crosses consumers'
declared major-version ranges; reconsider it whenever these tools are upgraded.
Remove it when upstream ranges resolve to patched minimatch versions without an
override, then verify the lockfile/tree, audit and frontend checks again. Do not
remove it solely because the npm resolution issue is fixed.

## Before business integration

Integrate one authorized case workflow at a time. Scope domain caches and pending
work to the current identity, recheck server authorization, extend the proxy only
for the newly authorized endpoints/methods, and preserve fresh-CSRF/no-unsafe-retry
semantics. Add real mutation/expired-session tests for that slice. Production TLS,
additional browser/assistive-technology review and any authentication redesign are
separate work. Do not disable CSRF or claim server logout.

Membership rosters, identity directories, general audit queries, and server logout
are not available APIs. Case discovery currently stops at 100 results; metadata
pages are live views; READY is not an integrity observation. Custody history is not
a general audit feed. Future screens must preserve these distinctions.

## Milestone 2 files

Runtime:
`frontend/src/auth/client.ts`, `frontend/src/auth/Login.tsx`,
`frontend/src/app/App.tsx`, `frontend/src/app/routes.ts`,
`frontend/src/features/Page.tsx`, `frontend/src/styles.css`.

Development/test configuration:
`frontend/config/local-boundary.ts`, `frontend/vite.config.ts`,
`frontend/package.json`, `frontend/playwright.config.ts`.
The existing `frontend/config/proxy-policy.ts` is unchanged.

Tests and isolated acceptance:
`frontend/tests/auth-client.test.ts`, `frontend/tests/proxy.test.ts`,
`frontend/tests/browser/auth-fixture.ts`,
`frontend/tests/browser/authentication.spec.ts`,
`frontend/tests/browser/foundation.spec.ts`,
`frontend/tests/https-test-server.mjs`,
`frontend/tests/integration/authentication.mjs`,
`frontend/tests/integration/cleanup.mjs`,
`frontend/tests/process-cleanup.test.ts`,
`scripts/demo/frontend_auth.py`, `scripts/demo/process_cleanup.py`.

CI report coverage:
`scripts/ci/frontend_reports.py`, `scripts/ci/test_frontend_reports.py`,
`scripts/ci/test_frontend_cleanup.py`.

Documentation:
`docs/frontend.md`, `docs/security-model.md`, `docs/demo.md`.
The local, Git-ignored `PLANS.md` was also updated.
