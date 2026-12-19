# Local development setup

Run commands from a trusted repository checkout. Use synthetic accounts and files.
The [isolated demo](demo.md) is the shortest way to exercise the backend without
creating a persistent local database. The steps here create a retained local environment.
See [what was actually executed](reproducibility.md) before treating this as a
verified deployment procedure.

## Toolchain

Use JDK 21 and set `JAVA_HOME` to its installation directory. `java -version`
alone is insufficient: the wrapper can select a different JVM from `JAVA_HOME`.
In PowerShell, with that variable set:

```powershell
java -version
.\mvnw.cmd -version
node --version
npm.cmd --version
python --version
docker version --format '{{.Server.Version}}'
docker compose version
```

Expect Java 21, Maven 3.10.3, Node `>=24.22.0 <25`, and npm 11.19.1. Python 3.11+
uses only its standard library. Docker must run Linux containers. Keep adequate
space for images, dependencies, and test data on your chosen drive; there is no
required drive letter. Network access is needed for uncached dependencies/images.
On Linux invoke the non-executable wrapper with `sh mvnw`, use `npm` and `python3`.
Native Linux execution has not been established by Windows acceptance.

`npm.cmd` avoids PowerShell's blocked `npm.ps1` shim without changing execution
policy. On Windows, run storage tests/demos as the same ordinary host account that
owns their private directories; an alternate sandbox identity may correctly be denied.
Do not weaken storage ACLs to accommodate it.

## Database and environment

[compose.yml](../compose.yml) supplies PostgreSQL only; the Java process runs on
the host. The [bootstrap SQL](../docker/postgres/init.sql) creates separate
migration/runtime roles and a migration-owned `vault` schema. Normal startup
applies Flyway V1–V8 using the migration role. Application JDBC uses the restricted
runtime role and does not create or change the schema.

The following PowerShell setup keeps passwords in the launching process. Use
three distinct generated passwords from a password manager; do not type secrets
into command literals, shell history, or source files.

```powershell
$env:DB_NAME = 'evidence_vault'
$env:DB_PORT = '5432'
$env:DB_URL = 'jdbc:postgresql://127.0.0.1:5432/evidence_vault'
$env:DB_ADMIN_USERNAME = 'vault_admin'
$env:DB_MIGRATION_USERNAME = 'vault_migrator'
$env:DB_USERNAME = 'vault_runtime'
foreach ($variable in 'DB_ADMIN_PASSWORD', 'DB_MIGRATION_PASSWORD', 'DB_PASSWORD') {
    $enteredSecret = Read-Host "Set distinct local $variable" -AsSecureString
    [Environment]::SetEnvironmentVariable($variable,
        [System.Net.NetworkCredential]::new('', $enteredSecret).Password, 'Process')
    $enteredSecret.Dispose()
}
docker compose config --quiet
docker compose up -d --wait postgres
```

Check each command's exit status before continuing. If port 5432 is occupied,
select a free `DB_PORT` and match it in `DB_URL`. Keep the database name in both
variables consistent. Do not print resolved Compose configuration: it contains
passwords. `config --quiet` validates without rendering values.

Alternatively, copy [.env.example](../.env.example) to a private `.env` and fill
its blank secrets. Compose reads it automatically; Maven and Java do not. Export
the same five `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, `DB_MIGRATION_USERNAME`, and
`DB_MIGRATION_PASSWORD` values into the Java process with a trusted local secret
launcher. The prompts above avoid needing a dotenv parser. Never commit `.env`.

The bootstrap runs only for a new Compose volume. Changing environment values
does not rotate credentials in an existing database. Preserve existing credentials
and data; never delete a populated volume to make setup succeed. Stop this local
database with `docker compose stop postgres`; its named volume remains intact.

## Private storage and external encryption key

Create a dedicated local directory outside the checkout, Vite's served tree, and
other web content. Its parents must be protected against rename/reparse attacks.
POSIX requires owner-only access (0700 directory; objects are created 0600).
On Windows use a protected inheritable ACL for the runtime account, optionally
SYSTEM/Administrators; broad ALLOW entries fail startup. The following creates a
new directory only, then applies the same owner-account ACL policy used by the demo:

```powershell
$storagePath = [System.IO.Path]::GetFullPath((Read-Host 'Absolute path for a NEW private storage directory'))
if (Test-Path -LiteralPath $storagePath) { throw 'Choose a new directory; preserve existing storage' }
$storageDirectory = New-Item -ItemType Directory -Path $storagePath
$storageUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
$storageAcl = [System.Security.AccessControl.DirectorySecurity]::new()
$storageAcl.SetAccessRuleProtection($true, $false)
$storageRule = [System.Security.AccessControl.FileSystemAccessRule]::new(
    $storageUser, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
$storageAcl.AddAccessRule($storageRule)
[System.IO.DirectoryInfo]::new($storageDirectory.FullName).SetAccessControl($storageAcl)
$env:VAULT_EVIDENCE_STORAGE = $storageDirectory.FullName
```

Generate a development key without printing or writing it:

```powershell
$evidenceKeyBytes = [byte[]]::new(32)
$evidenceRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $evidenceRng.GetBytes($evidenceKeyBytes) } finally { $evidenceRng.Dispose() }
$env:VAULT_EVIDENCE_KEY_BASE64 = [Convert]::ToBase64String($evidenceKeyBytes)
[Array]::Clear($evidenceKeyBytes, 0, $evidenceKeyBytes.Length)
$env:VAULT_EVIDENCE_KEY_ID = 'local-demo-1'
```

This is suitable for disposable synthetic data only unless you first arrange
protected key retention. Preserve the exact key and ID alongside coordinated
backup procedures for any retained environment. Closing the shell loses this
in-memory key. Do not rerun this block against retained evidence with the same ID,
alias the same key under other IDs, or share it across independent databases.
After restoring an older database, use a fresh key before new acquisitions.
There is only one active environment key and no historical-key registry or
rotation/recovery command. See [encoding, nonce budget, recovery, and durability](phase-1b-1.md).

| Variable | Requirement/default |
| --- | --- |
| `VAULT_EVIDENCE_STORAGE` | Required absolute private directory, pre-created |
| `VAULT_EVIDENCE_KEY_ID` | Required stable nonsecret identifier, 1–64 letters/digits/underscore/hyphen |
| `VAULT_EVIDENCE_KEY_BASE64` | Required Base64 of exactly 32 random bytes |
| `VAULT_EVIDENCE_MAX_BYTES` | Default 10485760; allowed 1–16777216 |
| `VAULT_EVIDENCE_CONCURRENT_UPLOADS` | Default 2; allowed 1–8 |
| `VAULT_EVIDENCE_CONCURRENT_READS` | Default 2; allowed 1–8, shared by downloads/verification |
| `SESSION_COOKIE_SECURE` | Default true; keep enabled for browser use |

Missing/malformed key configuration, unacceptable storage permissions, or an
existing cooperating writer cause normal startup to fail closed. Use exactly one
application instance and authoritative storage directory per database.

## Build and provision synthetic identities

```powershell
.\mvnw.cmd package
if ($LASTEXITCODE -ne 0) { throw 'Build failed; inspect locally' }
```

This builds the executable and runs unit tests, not PostgreSQL integration tests.
For an empty database, provision ADMIN first, then an INVESTIGATOR. No account is
created during normal startup. Each identity has one global role. Passwords must
be nonblank, at least 16 characters, and at most 72 UTF-8 bytes. Example usernames
below are synthetic; enter unique generated passwords privately:

```powershell
$env:VAULT_PROVISION_ENABLED = 'true'
$env:SPRING_MAIN_WEB_APPLICATION_TYPE = 'none'
try {
    foreach ($syntheticIdentity in @(
        @{ Username = 'demo.admin'; Role = 'ADMIN' },
        @{ Username = 'demo.investigator'; Role = 'INVESTIGATOR' }
    )) {
        $env:VAULT_PROVISION_USERNAME = $syntheticIdentity.Username
        $env:VAULT_PROVISION_ROLE = $syntheticIdentity.Role
        $identitySecret = Read-Host "Password for $($syntheticIdentity.Username)" -AsSecureString
        $env:VAULT_PROVISION_PASSWORD = [System.Net.NetworkCredential]::new('', $identitySecret).Password
        $identitySecret.Dispose()
        & "$env:JAVA_HOME\bin\java.exe" -jar target/secure-digital-evidence-vault-0.0.1-SNAPSHOT.jar
        if ($LASTEXITCODE -ne 0) { throw 'Provisioning failed; investigate before retrying' }
    }
} finally {
    Remove-Item Env:VAULT_PROVISION_PASSWORD, Env:VAULT_PROVISION_USERNAME,
        Env:VAULT_PROVISION_ROLE, Env:VAULT_PROVISION_ENABLED,
        Env:SPRING_MAIN_WEB_APPLICATION_TYPE -ErrorAction SilentlyContinue
}
```

Provisioning uses migration credentials and writes its audit in the same
transaction as the identity. It rejects duplicate usernames rather than modifying
accounts. The offline command needs no evidence key/storage; remove provisioning
flags before normal startup. Additional ANALYST/AUDITOR/INVESTIGATOR identities
can be provisioned offline, then granted compatible case responsibilities by the
case manager using their UUIDs. No user-directory API is provided.

## Start backend and interface

In the configured backend shell:

```powershell
& "$env:JAVA_HOME\bin\java.exe" -jar target/secure-digital-evidence-vault-0.0.1-SNAPSHOT.jar --server.address=127.0.0.1 --server.port=8080
```

`GET http://127.0.0.1:8080/actuator/health` is public aggregate health only.
All supported API workflows require authentication and service authorization.
Keep this HTTP listener on loopback; it is the development proxy's trusted hop.

In another shell, follow [frontend installation and HTTPS setup](frontend.md#runtime-and-installation).
The exact origin is `https://127.0.0.1:5173/`, proxying to
`http://127.0.0.1:8080`. Supply a browser-trusted certificate with IP SAN
`127.0.0.1` and a private key using `VAULT_DEV_TLS_CERT`/`VAULT_DEV_TLS_KEY`.
No certificates or CA are shipped. The browser refuses credential entry over
HTTP; keep Secure cookies enabled and do not bypass certificate errors to sign in.
Sign in as the synthetic investigator, create a case, and upload a small synthetic
file. Case creation grants that investigator initial MANAGER responsibility.
ADMIN is not an evidence-access shortcut. Custody transfers need a second
INVESTIGATOR or ANALYST with case access (see the provisioning note above); then
they can be requested and answered on the [custody page](frontend-custody.md).

Stop each host server with Ctrl+C. Close credential-bearing shells when finished;
retain keys securely first if keeping the synthetic database/ciphertext. Frontend
build preview has no backend proxy and is not an authenticated deployment.

## Verification and cleanup

Use [README test commands](../README.md#tests-and-checks),
[CI/security checks](ci-security.md), and [browser verification](frontend.md#verification-commands).
Tests and isolated demos generate their own credentials and databases, not this
Compose environment. Ryuk is disabled by Maven; a JVM shutdown hook
removes its PostgreSQL container, but forced termination can leave it behind. Harnesses check
ownership before stopping their containers/processes. Private diagnostic directories
are intentionally retained under ignored `tmp/`. Inspect exact run ownership before
manual cleanup; never use broad process termination, Docker prune, or volume deletion.
