# Documentation reproducibility record

Review date: 2026-11-16. Baseline: `87718295dc3bdd5220ac7ada3ffadcff2a23b0a6`.
The original main worktree was clean and matched freshly fetched origin/main.
Documentation edits are on `docs/portfolio-readiness`, uncommitted.

## Separate checkout

A local clone with independent Git/object storage was checked out at the exact
baseline under ignored `tmp/portfolio-clean-checkout`. Source/configuration were
unchanged and its tracked worktree remained clean after execution. No existing
project database, evidence, container or volume was deleted or reset. All accounts
and evidence used by acceptance were generated synthetic fixtures.

This establishes clean source/output inputs, not an empty machine or empty cache.
Maven used an existing host cache; PostgreSQL was already available locally.
Docker Desktop was started for validation. No dependency or infrastructure script
was changed to make the setup work.

| Executed check | Result |
| --- | --- |
| JDK / wrapper | Temurin 21.0.13; Maven Wrapper 3.9.11 |
| Node / npm / Python | 24.22.0 / 11.19.1 / 3.15.0 |
| Docker / image | Linux engine 29.9.2; postgres:17.11-alpine present |
| Compose configuration | Compose 5.6.1; config --quiet passed with ephemeral synthetic credentials, without starting a retained database |
| Backend `mvnw.cmd package` | BUILD SUCCESS; 24 unit/security/crypto/storage/custody tests, zero failures/errors/skips; executable built from clean source |
| Frontend `npm.cmd ci`, build, lint | Passed; build includes typecheck |
| Frontend `npm.cmd test` | 78 Node and 108 desktop/mobile Chrome results passed; teardown caveat below |
| Frontend report identity gate | Passed after completed teardown, no skips/retries |
| HTTP lifecycle demo | Passed provisioning, CSRF, acquisition, metadata, verification, custody transfer/retries, denials, identical retrieval and audit assertions |
| HTTPS real browser acceptance | Passed authentication/cookies, cases/grants, metadata, upload/replay, download, five verification outcomes, audit failure and immutable-original checks |
| Demo resource cleanup | Both harnesses confirmed their own container absent and discarded the tmpfs database; private diagnostics/ciphertext retained under ignored tmp/ |

The HTTPS harness used the JAR built by the package command above. Its optional
`--build-backend` mode was inspected but not rerun; no acceptance provenance file
from that optional mode is claimed for this review.

## Execution caveats

The inherited JAVA_HOME selected JDK 17 despite Java 21 on PATH. The host package
command explicitly selected JDK 21. An initial alternate-sandbox wrapper attempt
failed before Maven; host execution with the existing cache succeeded. Storage
permission checks were preserved. Use `mvnw.cmd -version` to verify the actual JVM.

The mocked browser suite finished its assertions but stalled during teardown
under the alternate sandbox identity. The report was initially incomplete and
correctly failed the report gate. Process inspection confirmed the exact
Playwright CLI, fixture shell/server and esbuild descendant by command line,
parentage and creation times. Only the two verified fixture processes were stopped
after matching precise creation times. PowerShell Stop-Process first returned an
internal error; checked CIM termination succeeded. The runner/shell then exited
normally with code zero and a complete passing report. Their processes and ports
5173/8080/4173 were confirmed released. This required intervention; unattended
mocked-suite teardown in that sandbox is not established. The separate host-user
real HTTPS acceptance subsequently exited zero with its own cleanup.

## Inspected, not executed

- Persistent Compose startup and manual password-prompt setup: configuration and
  bootstrap were inspected; acceptance used isolated containers with the same
  bootstrap/migrations instead of creating another retained database/volume.
- Manual external key/private-directory setup: checked against the crypto/storage
  classes and existing private-directory helper. Both demos actually used generated
  keys and protected storage; the new interactive instructions were not replayed.
- Browser-trusted certificate installation and interactive operator sign-in:
  operator trust setup was not changed. Automated HTTPS used an isolated context
  accepting its ephemeral test certificate, with Secure cookies retained.
- Full Java `verify`/Testcontainers suite: not repeated for documentation-only edits.
  Package ran the 24 unit tests, and both real-backend demos exercised PostgreSQL
  and Flyway V1–V8. These do not replace the full integration/concurrency suite;
  earlier 172-test results in feature reports remain historical evidence.
- Empty Maven cache downloads, image pulls, Linux/native POSIX behavior, hosted
  GitHub Actions, other browser engines and manual assistive-technology testing:
  outside this Windows run. No fresh vulnerability/dependency audit is claimed.

## Remaining publication decisions

Resolved on 2026-12-18: the owner selected the Apache License 2.0 (`LICENSE`), and
the README shows synthetic screenshots (see the run record below). Deployment, key
recovery/rotation and independent audit checkpoints remain outside this
documentation task.

## Documentation and repository checks

- Local Markdown links and anchors checked across README and every public guide;
  targets exist as tracked files or the new documentation review candidates.
  Broken private goals/plan/instructions links were removed, including the old
  phase-report plan link. Private journal/instruction files were not published.
- Markdownlint 0.45.0 passed across README and docs. Style rules MD013, MD024,
  MD033, MD036, MD041 and MD060 were excluded for existing long tables, historical
  duplicate headings and established formatting. PowerShell parsed all 18 fenced
  PowerShell blocks without executing them. Temporary lint tooling stayed under
  ignored tmp/ and changed no project dependency files.
- Gitleaks 8.30.1, with its pinned checksum verified, passed full fetched history
  and tracked/unignored worktree scans. Raw/redacted diagnostics remain ignored.
  Pattern detection is not a guarantee that every possible secret can be found.
- Git whitespace checks passed. The changed inventory is Markdown only; source,
  migrations, dependencies, scripts, CI and Compose are unchanged. Nothing is
  staged, committed, pushed, merged or submitted as a PR by this task.

## Run record 2026-12-18

The sections above record the 2026-11-16 documentation review. This section is a
later, separate record. Source: main at `6f6cd8b`. These results back the README
summary.

- GitHub Actions on `6f6cd8b`: all four jobs passed (Java verify, frontend
  verification, secrets in history and worktree, dependency vulnerabilities).
  Maven summary: 194 tests, 26 unit/MVC and 168 integration, with zero failures,
  errors or skips. Frontend: 99 Node tests, 124 browser test runs, report gate
  passed. CI script suite: 96 tests on Linux.
- Local Windows, same day: `npm test` ran 99 Node tests and 124 browser test runs
  (62 tests in desktop and mobile projects) with zero failures or skips;
  `frontend_reports.py`, `npm run build` and `npm run lint` passed. The CI script
  suite ran 94 tests on Windows (on `ded9d63`; `scripts/` is unchanged since).
- Local Windows, same day, on the change merged as `6f6cd8b`: full `clean verify`
  passed with 194 tests before three comment-only edits (class files compiled
  without debug information were identical before and after). `demo.py` and the
  real-backend HTTPS browser acceptance (`frontend_auth.py`) then passed on the
  final source.
- Screenshots in `docs/images/`: captured from a disposable environment built like
  `frontend_auth.py` (tmpfs PostgreSQL container, generated passwords and key,
  synthetic accounts, case and random bytes), with the backend in UTC and the
  frontend from the `docs/portfolio-polish` branch. The tamper
  image flipped the last byte of one ciphertext file in that environment only.
  Page screenshots at 1280 pixels wide, no PNG text or time chunks. The container
  and runtime directory were removed afterwards.
