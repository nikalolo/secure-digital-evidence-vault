# Frontend foundation

Milestone 1 is a local React + TypeScript + Vite interface with React Router.
It renders explicitly labelled previews and makes no backend requests. It has no
authentication, credential collection, file selection, API mutations, stored
application state, sample records, or invented metrics. Backend APIs and security
controls are unchanged.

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
npm.cmd run dev
```

Use `npm.cmd` because PowerShell execution policy may block the `npm.ps1` shim;
no execution-policy change is needed. On other shells use `npm` in place of
`npm.cmd`, after changing into `frontend/`.

Open **http://127.0.0.1:5173/**. Stop the server with Ctrl+C. Port conflicts fail
instead of silently selecting another port. No backend or Docker is needed to
view this foundation. Do not pass `--host 0.0.0.0` or expose it to a network.

## Verification commands

From `frontend/`:

```powershell
npm.cmd run typecheck
npm.cmd run build
npm.cmd run lint
npm.cmd test
npm.cmd run preview
```

Preview serves the production build at **http://127.0.0.1:4173/**; it has no API
proxy. Stop it with Ctrl+C. `npm test` runs Node proxy-policy tests followed by
Playwright browser checks against a server it starts and stops itself. Leave port
5173 free before testing. Tests use the installed **Google Chrome** channel; Chrome
must be installed. CI instead installs version-matched Chromium and its Ubuntu
dependencies using Playwright, and selects it when `CI` is set. No browser binary
is downloaded by the local commands above. Ignored XML/JSON reports support a
fail-closed CI check requiring each of the five named tests in both desktop and
mobile projects, with one passing execution per combination. Focused tests are
forbidden locally and in CI. Missing, duplicate, skipped, failed or incomplete
results are rejected; raw reports are not uploaded. Browser
checks run at 1440x1000 and 390x844, cover every route with axe WCAG A/AA checks,
direct entry/reload, breadcrumbs, history, keyboard focus, mobile dialog behavior,
absence of API calls/storage, and denied proxy methods/paths/hosts. Automated
accessibility checks do not replace a full assistive-technology review.

Screenshots, video, and Playwright traces are disabled. Generated `node_modules/`,
`dist/`, reports, and temporary npm cache are ignored. Do not commit them.

## Routes

| Route | Preview |
| --- | --- |
| `/login` | Login; no credential fields |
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

Contextual routes can be opened directly with identifiers in the address. Rendering
a route proves neither resource existence nor authorization. No example resource
identifiers are presented as real records. Future hosting must provide SPA fallback
for frontend routes while keeping API errors out of that fallback. The existing
Spring security configuration does not serve the SPA.

## Structure and design

`src/app/` owns route definitions, shell, navigation, and mobile dialog.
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

The development proxy uses the fixed target **http://127.0.0.1:8080**. It allows
only GET requests to `/api/auth/me`, `/api/auth/csrf`, `/api/cases`, UUID-qualified
case/evidence metadata routes, evidence download/custody routes, and exactly
`/actuator/health`. Query parameters are forwarded without changing the target.
All other `/api` and `/actuator` requests, including every mutation, are rejected
locally with 404. There is no configurable remote target, wildcard CORS, WebSocket
proxy, cookie rewriting, or TLS-validation bypass. The interface does not invoke
these routes in Milestone 1.

This HTTP preview is for a disconnected shell only. Before credential integration,
establish trusted local HTTPS/same-origin cookie behavior; keep backend Secure,
HttpOnly, SameSite and CSRF settings intact. Do not enter credentials through this
preview or use evidence files to test the foundation. No TLS or authentication
guarantee is claimed for the current UI. Local proxy policy is defense in depth,
not a replacement for backend authorization.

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

## Next milestone requirements

Authentication requires an explicit Basic-in-memory client, real `/me` and CSRF
handling, a trusted HTTPS browser origin, failure cleanup, and tests for expired
CSRF sessions and account changes. Resolve browser Basic challenge/cache and local
sign-out limitations before claiming reliable logout. Only then extend the proxy
method allowlist for the authorized integration slice. Do not disable CSRF.

Membership rosters, identity directories, general audit queries, and server logout
are not available APIs. Case discovery currently stops at 100 results; metadata
pages are live views; READY is not an integrity observation. Custody history is not
a general audit feed. Future screens must preserve these distinctions.
