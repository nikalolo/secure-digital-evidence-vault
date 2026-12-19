# CI and security checks

The `CI` workflow runs on every push and pull request, manual dispatch, and Monday at 06:23 UTC. There are no path filters. Four independent jobs must pass: `Frontend verification`, `Java 21 clean verify`, `Dependency vulnerabilities`, and `Secrets in history and worktree`. Configure all four as required checks in repository branch protection/rulesets after their first successful hosted run. A repository administrator must enable Actions; fork pull requests may need GitHub's normal first-contributor approval.

## Frontend verification

The independent `Frontend verification` job uses Ubuntu 24.04 and Node 24.22.0
(major 24, satisfying the frontend engine floor). SHA-pinned checkout/setup-node
actions inherit only `contents: read`; checkout credentials are not persisted.
Setup-node caches npm's download cache keyed by `frontend/package-lock.json`, not
node_modules, credentials, browser state or test reports.

From `frontend/`, CI runs `npm ci`, `npm audit` (all scopes/severities), typecheck,
lint, production build, `npx --no-install playwright install --with-deps chromium`,
and `npm test`. CI uses Playwright's version-matched Chromium; local tests retain
installed Chrome. No Java backend, database, secrets or service containers are
needed. Installation, audit, build and test errors fail the job. Retries are off,
focused browser tests fail locally and in CI. `scripts/ci/frontend_reports.py`
preserves the two-test proxy floor and requires the exact five reviewed browser
test identities in `foundation.spec.ts` in both `desktop` and `mobile` projects.
Each combination must execute once and pass, with no skips, failures, flaky
results, report errors or inconsistent statistics. Missing/duplicate/unknown
identities, missing projects, incomplete reports, sharding, repeats and retries
are rejected. The reported configuration must enable `forbidOnly`; a focused
run therefore fails even if every remaining test passes. Update the explicit
identity/project contract only for a reviewed coverage change.

Local XML/JSON reports are ignored and never uploaded; traces, video and screenshots
remain disabled. No frontend artifact upload step exists. Add the new job as a
required check after its first successful hosted execution. Local Windows results
do not establish Ubuntu browser installation or GitHub cache behavior.

## Verification contract

Ubuntu 24.04 runners use Temurin Java 21 and Maven Wrapper 3.10.3. `setup-java` caches Maven dependencies with the POM and wrapper configuration as cache inputs. Only the verification job saves that cache. The dependency job restores it read-only, because it never downloads the plugins that `clean verify` needs and a cache saved by it would be incomplete. It downloads the CycloneDX plugin whenever the restored cache does not contain it. No Windows cache path, Docker Desktop configuration, `.env`, application credentials, GitHub secret, or deployment environment is required. The wrapper distribution has a SHA-256 pin. The runner invokes it through `sh`: the existing file is tracked as mode 100644. `.gitattributes` enforces LF for the Linux script.

`python3 scripts/ci/checks.py verify` executes `sh mvnw --batch-mode --no-transfer-progress -Dstyle.color=never clean verify`. Maven executes Surefire unit/MVC/security tests and Failsafe PostgreSQL Testcontainers integration/security tests, including clean/populated migration validation. Both plugins fail if no tests are found. The separate report gate rejects missing, malformed, inconsistent, failed, errored, empty or skipped suites. The accepted baseline floors are 6 MVC, 8 crypto, 7 storage, 5 custody and 168 PostgreSQL tests (194 total); each of the ten PostgreSQL test classes has its own floor. Added suites are also checked for failures/skips. Coverage reductions require explicit review of `SUITES` in the script; never lower floors to bypass failures. No test-skip flags, Docker-unavailable skips, retries or `continue-on-error` are configured.

PostgreSQL 17.11-alpine is created by the tests with random bootstrap/runtime/migration passwords and an ephemeral evidence key. CI supplies none of these values. The real bootstrap SQL and Flyway migrations remain authoritative. Docker must be accessible from the runner host. Ryuk remains disabled by Failsafe to preserve the existing prohibition on mounting the Docker socket in containers. All PostgreSQL test classes share one container, which a JVM shutdown hook removes; forced termination may leave a container on a local machine. Hosted runner teardown removes its disposable environment. Do not run these jobs on persistent self-hosted runners without a separate isolation/cleanup design.

## Security tools and failure policy

- **OSV-Scanner 2.7.0:** CycloneDX Maven Plugin 2.9.3 generates `target/bom.json` from Maven's resolved graph, explicitly including test scope as well as transitive/runtime dependencies. OSV queries its live vulnerability service for those versions, with `--all-vulns`. Every SBOM Maven component must appear in the scanner result. Any finding, scanner error, missing package result, invalid report, failed SBOM generation, failed download or checksum mismatch fails CI. There is no severity cutoff or suppression file. Investigate affected versions, upgrade within the existing dependency-management model, then run full verification. An unreachable service is an infrastructure failure, never a clean scan. Versioned package matching is not an exploitability assessment or a guarantee that an unreported dependency is safe.
- **Gitleaks CLI 8.30.1:** scans all fetched Git history using the single argument `--log-opts=--all --full-history --diff-merges=separate`, and a temporary copy of current tracked/unignored source files. Explicit separate-parent merge diffs include secrets introduced only during merge resolution, even when subsequently removed. A shallow repository is rejected. Standard maintained rules apply, `--redact=100` is mandatory, inline allow comments are ignored, and no baseline/allowlist is supplied. Any finding or execution error fails CI. Local scans include uncommitted and new unignored files, while generated/ignored evidence, logs and scanner downloads are excluded from the source copy. History scanning still examines committed files even if now ignored. A leaked real credential requires revocation/rotation and incident review; deleting its current line does not remove it from history. Pattern-based detection cannot recognize every secret.
- **Dependabot:** weekly Maven and GitHub Actions update proposals. Action pins can be updated by Dependabot. Custom scanner versions, release-asset SHA-256 values in `TOOLS`, the CycloneDX goal version, the google-java-format version in `pom.xml`, and the Maven distribution/checksum require manual review. Consult the upstream release, verify its published asset digest and update version plus digest together. Scanner downloads are checked against committed digests before extraction/execution; archives are never extracted wholesale.

All action references use full upstream commit SHAs with version comments. The workflow has only `contents: read`, disables checkout credential persistence, and uses `pull_request` rather than `pull_request_target`. There are no write tokens, PR comments, SARIF uploads, deployment permissions, production credentials or secret-based scanner licenses. Only safe Markdown summaries are uploaded, with seven-day retention. Fork runs use the same checks without privileged secrets. PR code still executes on the disposable runner: workflow changes and dependency/plugin execution require normal code review.

## Local execution

Prerequisites: Java 21, Python 3.11+ (standard library only), Git with full history, Docker's Linux engine, and outbound HTTPS to Maven Central, GitHub release assets and the OSV service. The pinned scanner binaries support Linux/Windows x86-64; unsupported architectures fail explicitly. First scanner runs download binaries into ignored `.ci-tools/`. Ubuntu hosted runners provide Python; no Python packages need installation.

The automation suite contains 96 tests on Windows and 98 on Linux (CI): mocked/report tests, live process-cleanup regressions (two on Windows, four on Linux) and one real Git/Gitleaks merge-history regression. The real test installs the existing checksum-pinned Gitleaks binary if necessary, so a first run needs GitHub release access. It never skips when the tool is unavailable. It creates its own temporary repository, disables inherited Git state/global configuration and hooks for fixture mutations, and checks the actual project's HEAD and refs remain unchanged. A generated synthetic token exists only in a merge-resolution commit and is removed from the fixture worktree. The former log command must return clean; the corrected wrapper must detect the merge commit, return nonzero, leave the worktree scan clean and redact the token in reports, logs and summaries. A private temporary `GIT_TRACE` proves the flags reach Git. The fixture and its reports are deleted on exit.

Linux:

```bash
python3 -m unittest discover -s scripts/ci -p 'test_*.py' -v
python3 scripts/ci/checks.py verify
python3 scripts/ci/checks.py dependencies
python3 scripts/ci/checks.py secrets
```

Windows PowerShell, with `JAVA_HOME` set to JDK 21:

```powershell
.\mvnw.cmd -version
python -m unittest discover -s scripts/ci -p 'test_*.py' -v
python scripts/ci/checks.py verify
python scripts/ci/checks.py dependencies
python scripts/ci/checks.py secrets
```

Run local checks sequentially: `clean` removes `target`, including earlier reports.
Application tests require no persistent database or `.env`. Windows account-only
storage ACLs require running Maven as the directory owner, outside an alternate
sandbox identity. Do not loosen ACL validation. An optional host Maven cache may
be selected separately; ensure Docker has space on your chosen storage drive.

Scanner-using checks must also run sequentially because the installer refreshes the cached executable; simultaneous local invocations can hit a Windows executable-file lock. The existing hosted jobs have separate workspaces. To run only the real merge regression from the repository root, use `python -m unittest discover -s scripts/ci -p test_checks.py -k merge_only -v` (use `python3` on Linux).

For direct Maven diagnosis use `sh mvnw clean verify` on Linux or
`.\mvnw.cmd clean verify` on Windows. `test` and `package` alone do not execute
Failsafe integration tests. `python scripts/ci/checks.py reports` checks existing
XML without executing tests; it does not establish a fresh successful lifecycle.

## Reading failures without exposing sensitive output

Actions step summaries and downloaded `*-summary` artifacts contain only baseline suite labels, counts, Java method names (without parameter values), fixed diagnostics and public vulnerability identifiers/links. They exclude test exception messages, stack traces, system properties, request bodies, evidence contents and raw process output. Maven/test output and both scanner streams are redirected to ignored local files. Surefire/Failsafe also omit their system-properties XML element and redirect test output to files. Do not enable Maven `-X`, shell tracing, Docker inspection/environment dumps or raw report uploads in CI.

1. **Missing suite, coverage floor or skipped test:** confirm the Failsafe/Surefire naming/configuration and lifecycle. A failed early unit test can prevent integration execution; both the earlier failure and missing integration report should be visible. Never add skip flags or disabled tests as remediation.
2. **Failing method:** reproduce full verification locally, then inspect `logs/maven-verify.log`, `target/surefire-reports/` and `target/failsafe-reports/` privately. XML, stack traces and assertion values can contain ephemeral secrets or synthetic evidence. These raw diagnostics are deliberately not retained as Actions artifacts; reproduce an intermittent hosted failure privately if the summary is insufficient.
3. **Docker discovery/pull failure:** check engine access, image availability and HTTPS. The local user file `~/.testcontainers.properties` currently forces `NpipeSocketClientProviderStrategy`; do not copy it to Linux. No Docker host/socket override is committed. PostgreSQL fixture paths are repository-relative, not Windows absolute paths.
4. **Dependency failure:** inspect the public OSV links in the summary and local `target/ci/osv.json`, `logs/osv.log`, `logs/sbom.log` and SBOM. Download/query/report failures are distinct from proof of a vulnerability-free graph, and remain failures.
5. **Secret failure:** inspect redacted `target/ci/secrets-history.json`, `target/ci/secrets-worktree.json`, `logs/gitleaks-history.log` and `logs/gitleaks-worktree.log` privately. File/commit/line metadata identifies the source; never paste suspected values publicly.
6. **Job timeout/cancellation/preflight error:** an absent summary artifact is itself an error. It is not a successful check. Rerun after addressing the infrastructure problem.
7. **Java formatting failure:** Spotless checks google-java-format (AOSP style) in the `validate` phase, before any test runs, so required suites are reported missing too. Run the Maven wrapper with `spotless:apply`, review the diff and rerun. While working locally, `-Dspotless.check.skip` skips the check; never use it in CI.
8. **Dependency/plugin resolution failure in the verification job:** Maven could not download an artifact, sometimes before any test runs, so required suites are reported missing too. If the same commit passed before, rerun the failed job once. If it fails again, check Maven Central availability and reproduce locally. For the dependency job, see item 4.
9. **No known failure pattern matched:** Maven failed in a way the summary does not recognize, for example a crash. Reproduce the full lifecycle locally.

Windows storage fixtures choose a protected ACL; POSIX fixtures enforce 0700 directories and production code creates 0600 objects. The existing symlink test executes controlled no-follow checks on Windows (native symlink privilege is unavailable) and actual symlinks on POSIX. No platform branch or security assertion was weakened for CI. Native POSIX behavior, fresh Maven downloads, Actions cache restore/save, fork permissions, artifact publication, scheduling and required-check integration need a real GitHub-hosted run to confirm.

These checks do not provide SAST, container-image vulnerability scanning, penetration testing, secret rotation, or proof of production readiness. No application security control or migration is changed by this automation.

## Local acceptance evidence (2026-11-08)

| Check | Observed result |
| --- | --- |
| Windows-host Java 21.0.13 Wrapper `clean verify`, D: cache, Docker 29.9.2 | BUILD SUCCESS in 4m 19s; 172 passed (24 unit/MVC, 148 PostgreSQL), zero failures/errors/skips |
| Automation regression tests after final-review corrections | 23 passed: previous 11 plus 11 Gitleaks workflow tests and one real isolated merge-history regression |
| OSV 2.7.0 with `--all-vulns` | 147 resolved Maven components, all 147 represented in results; no reported vulnerabilities |
| Gitleaks 8.30.1 after final-review corrections | Full local Git history including separate-parent merge diffs and tracked/unignored worktree passed |
| Negative scanner smoke checks | Generated synthetic GitHub-shaped token detected with exit 1 and full redaction; known-vulnerable synthetic Log4j 2.14.1 SBOM detected with exit 1 |
| actionlint 1.7.12 | Workflow accepted; validator download SHA-256 verified |
| Repository hygiene | `git diff --check` passed; raw logs, evidence, reports, binaries and Python cache ignored; V1-V8 unchanged |

The initial negative OSV fixture used an unsupported SBOM filename and failed parsing. Renaming it to a nested `bom.json` produced the expected vulnerability result. Production uses the accepted `target/bom.json` path and the current `--lockfile` option. Synthetic smoke inputs/output remain ignored under `target/ci/`, not in application dependencies or source.

Final-review verification: all 23 automation tests passed with zero skips, and the focused real merge-history test passed separately. The 11 new mocked Gitleaks workflow tests cover clean scans, either scan's findings/nonzero status/execution exception/missing or malformed or non-list report, findings despite exit zero, shallow rejection before installation, enforced redaction/history flags, removed caller configuration, and safe download/error/finding output. The real regression verified both control/corrected scanner exit codes, attribution to the merge, actual Git flags, redaction and unchanged project HEAD/refs. Actionlint and `git diff --check` passed. An initial fixture read needed an explicit safe-directory setting for the reviewed project path under the alternate Windows identity; fixture mutations remain isolated. A concurrent standalone rerun hit the Windows executable lock and passed when rerun sequentially. No application, Maven, dependency-scanner or workflow configuration changed during these corrections, so the previous 172-test Java and 147-dependency results were retained rather than rerun. Nothing was staged.

This is Windows local acceptance evidence. No hosted workflow has run during this change, and no commit, push, deployment or remote-repository creation was performed. First hosted execution must confirm Linux POSIX/native-symlink behavior, fresh resolution/downloads, action runtime compatibility, caching, read-only fork execution, safe summaries/artifacts, schedules and required-check configuration.

Upstream references: [GitHub secure workflow use](https://docs.github.com/en/actions/security-for-github-actions/security-guides/security-hardening-for-github-actions), [OSV source scanning](https://google.github.io/osv-scanner/scan-source/), [CycloneDX Maven Plugin](https://cyclonedx.github.io/cyclonedx-maven-plugin/), [Gitleaks CLI](https://github.com/gitleaks/gitleaks/tree/v8.30.1), [Dependabot configuration](https://docs.github.com/en/code-security/dependabot/working-with-dependabot/dependabot-options-reference).
