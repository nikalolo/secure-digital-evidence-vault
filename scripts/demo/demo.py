#!/usr/bin/env python3
"""Isolated real-HTTP evidence lifecycle demonstration. Standard library only."""

import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid


ROOT = Path(__file__).resolve().parents[2]
IMAGE = "postgres:17.11-alpine"
LABEL = "io.github.secureevidence.vault.demo"


class DemoFailure(Exception):
    """Only fixed, non-sensitive diagnostics may be raised here."""


def require(condition, message):
    if not condition:
        raise DemoFailure(message)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward Basic credentials or CSRF tokens to a redirect target.
        return None


class Client:
    def __init__(self, base, username=None, password=None):
        require(re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", base), "Loopback HTTP required")
        self.base = base
        self.auth = None if username is None else "Basic " + base64.b64encode(
            f"{username}:{password}".encode("utf-8")).decode("ascii")
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def call(self, method, path, expected=200, body=None, headers=None, csrf=True):
        require(path.startswith("/api/") or path == "/actuator/health", "Invalid API path")
        request_headers = dict(headers or {})
        if self.auth:
            request_headers["Authorization"] = self.auth
        if method == "POST" and csrf:
            # Match the application's real-HTTP tests: acquire the current token
            # before each mutation, retaining this client's session cookie jar.
            token = self.json("GET", "/api/auth/csrf")
            require(token["headerName"] == "X-CSRF-TOKEN", "Unexpected CSRF contract")
            request_headers[token["headerName"]] = token["token"]
        request = urllib.request.Request(self.base + path, data=body,
                                         headers=request_headers, method=method)
        try:
            response = self.opener.open(request, timeout=20)
        except urllib.error.HTTPError as error:
            response = error
        except (OSError, urllib.error.URLError):
            raise DemoFailure("HTTP connection failed") from None
        with response:
            status = response.code
            data = response.read(1024 * 1024 + 1)
            response_headers = response.headers
        require(len(data) <= 1024 * 1024, "HTTP response exceeded demo limit")
        require(status == expected, f"{method} {path}: expected {expected}, received {status}")
        return data, response_headers

    def json(self, method, path, expected=200, body=None, csrf=True):
        data, _ = self.call(method, path, expected,
                            None if body is None else json.dumps(body).encode("utf-8"),
                            {"Content-Type": "application/json"}, csrf)
        try:
            return json.loads(data)
        except (ValueError, UnicodeError):
            raise DemoFailure("Invalid JSON response") from None


def lifecycle(base, credentials):
    clients = {name: Client(base, name, password) for name, password in credentials.items()}
    admin, first, second, auditor = [clients[name] for name in
                                     ("demo-admin", "demo-first", "demo-second", "demo-auditor")]
    identities = {name: client.json("GET", "/api/auth/me")["id"]
                  for name, client in clients.items()}
    first_id, second_id = identities["demo-first"], identities["demo-second"]
    Client(base).call("GET", "/api/auth/me", 401)
    Client(base, "demo-first", secrets.token_urlsafe(32)).call("GET", "/api/auth/me", 401)
    first.call("POST", "/api/cases", 403, b"{}", {"Content-Type": "application/json"}, csrf=False)
    case = first.json("POST", "/api/cases", 201, {
        "title": "Synthetic lifecycle demonstration", "description": "Generated demo data only"})
    case_id = str(uuid.UUID(case["id"]))
    case_path = f"/api/cases/{case_id}"
    require(case["createdBy"] == first_id and case["responsibleInvestigator"] == first_id,
            "Case attribution mismatch")
    require(first.json("GET", case_path) == case, "Case detail mismatch")
    require(any(item["id"] == case_id for item in first.json("GET", "/api/cases")),
            "Created case missing from list")
    second.call("GET", case_path, 404)
    admin.call("GET", case_path, 404)
    require(admin.json("GET", "/api/cases") == [], "ADMIN received implicit case access")
    print("PASS: authentication, CSRF, case creation and case isolation", flush=True)

    # Small synthetic file in memory; never printed or saved as plaintext.
    original = b"Synthetic evidence for the vault demo\n" + secrets.token_bytes(128)
    digest = hashlib.sha256(original).hexdigest()
    data, _ = first.call("POST", case_path + "/evidence", 201, original, {
        "Content-Type": "application/octet-stream", "X-Evidence-Filename": "synthetic.bin",
        "Idempotency-Key": str(uuid.uuid4())})
    evidence = json.loads(data)
    evidence_id = str(uuid.UUID(evidence["id"]))
    evidence_path = case_path + "/evidence/" + evidence_id
    require(evidence["caseId"] == case_id and evidence["submittedBy"] == first_id,
            "Evidence attribution mismatch")
    require(evidence["sha256"] == digest and evidence["byteCount"] == len(original),
            "Acquisition digest or byte count mismatch")
    metadata = first.json("GET", evidence_path)
    public_fields = {"id", "originalFilename", "receivedAt", "submittedBy", "byteCount", "sha256", "status"}
    require(set(metadata) == public_fields and metadata["status"] == "READY",
            "READY metadata contract mismatch")
    require(all(metadata[key] == evidence[key] for key in public_fields - {"status"}),
            "Metadata differs from acquisition facts")
    page = first.json("GET", case_path + "/evidence?limit=1")
    require(page == {"items": [metadata], "nextCursor": None}, "Metadata page mismatch")
    require(first.json("POST", evidence_path + "/verify") == {"outcome": "VERIFIED"},
            "SHA-256 verification failed")
    for client in (second, admin):
        client.call("GET", evidence_path, 404)
        client.call("GET", evidence_path + "/download", 404)
        client.call("POST", evidence_path + "/verify", 404)
    first.call("POST", evidence_path + "/verify", 403, csrf=False)
    Client(base).call("GET", evidence_path + "/download", 401)
    print("PASS: encrypted acquisition, READY metadata, SHA-256 verification and nonmember denials", flush=True)

    for name, responsibility in (("demo-second", "INVESTIGATOR"), ("demo-auditor", "AUDITOR")):
        membership = first.json("POST", case_path + "/memberships", 201,
                                {"userId": identities[name], "responsibility": responsibility})
        require(membership["responsibility"] == responsibility and membership["userId"] == identities[name],
                "Membership result mismatch")
    second.call("POST", case_path + "/memberships", 403,
                json.dumps({"userId": identities["demo-admin"], "responsibility": "MANAGER"}).encode(),
                {"Content-Type": "application/json"})
    require(auditor.json("GET", evidence_path) == metadata, "AUDITOR metadata detail mismatch")
    require(auditor.json("GET", case_path + "/evidence")["items"] == [metadata],
            "AUDITOR metadata list mismatch")
    auditor.call("GET", evidence_path + "/download", 404)
    auditor.call("POST", evidence_path + "/verify", 404)
    # A second case proves evidence IDs cannot cross case boundaries even for its manager.
    other = first.json("POST", "/api/cases", 201, {"title": "Synthetic isolation case", "description": ""})
    wrong_path = f"/api/cases/{uuid.UUID(other['id'])}/evidence/{evidence_id}"
    first.call("GET", wrong_path, 404)
    first.call("GET", wrong_path + "/download", 404)
    first.call("POST", wrong_path + "/verify", 404)
    print("PASS: case grants, management boundary, AUDITOR metadata-only policy and cross-case denial", flush=True)

    custody_path = evidence_path + "/custody"
    initial = first.json("GET", custody_path)
    require(initial["custodianId"] == first_id and initial["version"] == 0
            and [event["action"] for event in initial["events"]] == ["INGESTED"],
            "Initial custody mismatch")
    transfer_id = str(uuid.uuid4())
    request = {"requestId": transfer_id, "recipientId": second_id,
               "expectedVersion": 0, "reason": "Synthetic investigator handover"}
    pending = first.json("POST", custody_path + "/requests", body=request)
    require(pending["state"] == "PENDING" and pending["requester_id"] == first_id
            and pending["recipient_id"] == second_id, "Transfer request mismatch")
    require(first.json("POST", custody_path + "/requests", body=request) == pending,
            "Transfer request retry mismatch")
    during = second.json("GET", custody_path)
    require(during["custodianId"] == first_id and during["version"] == 1,
            "Request prematurely changed custodian")
    resolution_path = custody_path + f"/requests/{transfer_id}/accept"
    resolution = {"expectedVersion": 1, "reason": "Synthetic handover accepted"}
    first.call("POST", resolution_path, 404, json.dumps(resolution).encode(),
               {"Content-Type": "application/json"})
    accepted = second.json("POST", resolution_path, body=resolution)
    require(accepted["state"] == "ACCEPTED", "Transfer was not accepted")
    require(second.json("POST", resolution_path, body=resolution) == accepted,
            "Transfer acceptance retry mismatch")
    history = auditor.json("GET", custody_path)
    require(history["custodianId"] == second_id and history["version"] == 2,
            "Final custody projection mismatch")
    events = history["events"]
    require([event["sequence"] for event in events] == [0, 1, 2]
            and [event["action"] for event in events] == ["INGESTED", "TRANSFER_REQUESTED", "TRANSFER_ACCEPTED"]
            and [event["actor_id"] for event in events] == [first_id, first_id, second_id],
            "Custody history sequence or attribution mismatch")
    require(first.json("GET", custody_path + "?after=1")["events"] == [events[2]],
            "Custody history continuation mismatch")
    print("PASS: two-party custody transfer, wrong-actor denial, retries and sequenced history", flush=True)

    for client in (first, second):
        downloaded, headers = client.call("GET", evidence_path + "/download")
        require(downloaded == original and hashlib.sha256(downloaded).hexdigest() == digest,
                "Downloaded bytes differ from original")
        require(headers.get("Cache-Control") == "no-store"
                and headers.get("X-Content-Type-Options") == "nosniff"
                and headers.get("Content-Disposition", "").startswith("attachment;")
                and headers.get_content_type() == "application/octet-stream",
                "Download security headers mismatch")
    require(second.json("POST", evidence_path + "/verify") == {"outcome": "VERIFIED"},
            "Post-transfer integrity verification failed")
    require(second.json("GET", evidence_path) == metadata, "Acquisition metadata changed after transfer")
    auditor.call("GET", evidence_path + "/download", 404)
    auditor.call("POST", evidence_path + "/verify", 404)
    print("PASS: both authorized investigators retrieve identical bytes; custody preserves case access policy", flush=True)
    return case_id, evidence_id


def acl_failure_diagnostic(stderr):
    """Allowlist structured error metadata; never echo raw PowerShell output."""
    fallback = "Private directory ACL setup failed (PowerShell diagnostic unavailable)"
    try:
        data = json.loads(stderr.decode("utf-8"))
        if not isinstance(data, dict):
            return fallback
        stage = data.get("stage")
        kind = data.get("exception")
        hresult = data.get("hresult")
        native = data.get("nativeError")
        if stage not in {"path-resolution", "acl-construction", "acl-application"}:
            return fallback
        if kind not in {"UnauthorizedAccessException", "SecurityException", "PrivilegeNotHeldException",
                        "DirectoryNotFoundException", "FileNotFoundException", "ItemNotFoundException",
                        "ArgumentException", "IOException", "Win32Exception", "InvalidOperationException",
                        "NotSupportedException", "ProviderInvocationException", "MethodInvocationException"}:
            kind = "OtherException"
        if type(hresult) is not int or not -(2**31) <= hresult < 2**31:
            return fallback
        detail = f"{stage}; {kind}; HRESULT=0x{hresult & 0xffffffff:08X}"
        if type(native) is int and 0 <= native <= 65535:
            detail += f"; Win32={native}"
        return f"Private directory ACL setup failed ({detail})"
    except (ValueError, UnicodeError, AttributeError, RecursionError):
        return fallback


def private_directory(path):
    try:
        path = path.absolute()
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    except (OSError, ValueError, RuntimeError):
        raise DemoFailure("Private directory setup failed (path-resolution/creation)") from None
    if os.name == "nt":
        # Replace inherited ACLs before creating any logs or encrypted objects.
        # Persist only modified Access rules. Set-Acl expands to All sections on
        # Windows PowerShell 5.1 and can unnecessarily require SACL privileges.
        script = """$ErrorActionPreference='Stop'
$stage='path-resolution'
try {
$target=Get-Item -LiteralPath $env:VAULT_DEMO_PRIVATE_DIRECTORY -Force
if (-not $target.PSIsContainer) { throw [System.IO.IOException]::new() }
$stage='acl-construction'
$user=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$acl=[System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true,$false)
$rule=[System.Security.AccessControl.FileSystemAccessRule]::new($user,'FullControl','ContainerInherit,ObjectInherit','None','Allow')
$acl.AddAccessRule($rule)
$stage='acl-application'
[System.IO.DirectoryInfo]::new($env:VAULT_DEMO_PRIVATE_DIRECTORY).SetAccessControl($acl)
} catch {
$failure=$_.Exception
while ($null -ne $failure.InnerException) { $failure=$failure.InnerException }
$native=$null
if ($failure -is [System.ComponentModel.Win32Exception]) { $native=$failure.NativeErrorCode }
$diagnostic=@{stage=$stage;exception=$failure.GetType().Name;hresult=$failure.HResult;nativeError=$native}
[Console]::Error.WriteLine(($diagnostic | ConvertTo-Json -Compress))
exit 1
}
"""
        try:
            result = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script],
                                    env={**os.environ, "VAULT_DEMO_PRIVATE_DIRECTORY": str(path)},
                                    capture_output=True, timeout=30)
        except subprocess.TimeoutExpired:
            raise DemoFailure("Private directory ACL setup failed (PowerShell timeout; ACL state unknown)") from None
        except OSError:
            raise DemoFailure("Private directory ACL setup failed (PowerShell launch)") from None
        if result.returncode != 0:
            raise DemoFailure(acl_failure_diagnostic(result.stderr))
    else:
        path.chmod(0o700)


def child_environment():
    # Do not inherit application/provisioning overrides or JVM option injection.
    prefixes = ("DB_", "VAULT_", "SPRING_", "SERVER_", "MANAGEMENT_", "LOGGING_", "HIBERNATE_")
    return {key: value for key, value in os.environ.items()
            if not key.upper().startswith(prefixes)
            and key.upper() not in {"JAVA_TOOL_OPTIONS", "JDK_JAVA_OPTIONS", "_JAVA_OPTIONS"}}


def command(args, env=None, input_text=None, timeout=60):
    try:
        result = subprocess.run(args, env=env, input=input_text, text=True,
                                capture_output=True, timeout=timeout, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired):
        raise DemoFailure("Local tool failed or timed out; check prerequisites") from None
    require(result.returncode == 0, "Local tool failed; check Docker, Java and private application logs")
    return result.stdout.strip()


def check_java(java):
    try:
        result = subprocess.run([java, "-version"], env=child_environment(),
                                capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.TimeoutExpired):
        raise DemoFailure("Cannot check Java version; select Java 21+ with --java") from None
    match = re.search(r'version "(?:1\.)?([0-9]+)', result.stdout + result.stderr)
    require(result.returncode == 0 and match is not None and int(match[1]) >= 21,
            "Java 21+ is required; select its executable with --java")


def audit_checks(container, case_id, evidence_id):
    # UUID validation is mandatory before interpolation. These are server-generated IDs.
    case_id, evidence_id = str(uuid.UUID(case_id)), str(uuid.UUID(evidence_id))
    sql = f"""BEGIN READ ONLY;
SELECT json_build_object(
 'provisioned', (SELECT count(*) FROM vault.security_event WHERE action='IDENTITY_PROVISIONED'),
 'case_created', (SELECT count(*) FROM vault.security_event WHERE case_id='{case_id}' AND action='CASE_CREATED'),
 'memberships', (SELECT count(*) FROM vault.security_event WHERE case_id='{case_id}' AND action='MEMBERSHIP_ASSIGNED'),
 'ingestion', (SELECT count(*) FROM vault.evidence_event WHERE evidence_id='{evidence_id}' AND outcome='READY'),
 'metadata_allowed', (SELECT count(*) FROM vault.evidence_metadata_event WHERE case_id='{case_id}' AND outcome='ALLOWED'),
 'metadata_denied', (SELECT count(*) FROM vault.evidence_metadata_event WHERE evidence_id='{evidence_id}' AND outcome='DENIED'),
 'read_denied', (SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='{evidence_id}' AND outcome='DENIED'),
 'filter_rejected', (SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='{evidence_id}' AND outcome='HTTP_REJECTED'),
 'verified', (SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='{evidence_id}' AND outcome='VERIFIED'),
 'released', (SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='{evidence_id}' AND outcome='RELEASE_AUTHORIZED'),
 'server_write', (SELECT count(*) FROM vault.evidence_read_event WHERE evidence_id='{evidence_id}' AND outcome='SERVER_WRITE_COMPLETED'),
 'custody_allowed', (SELECT count(*) FROM vault.custody_audit WHERE evidence_id='{evidence_id}' AND action IN ('REQUEST','ACCEPT') AND status=200),
 'custody_denied', (SELECT count(*) FROM vault.custody_audit WHERE evidence_id='{evidence_id}' AND action='ACCEPT' AND status=404)
); COMMIT;
"""
    # Local Unix socket, restricted runtime role, SELECT only; no credentials in argv.
    output = command(["docker", "exec", "-i", container, "psql", "-X", "-qAt",
                      "-v", "ON_ERROR_STOP=1", "-U", "vault_runtime", "-d", "evidence_vault"], input_text=sql)
    counts = json.loads(output)
    floors = {"provisioned": 4, "case_created": 1, "memberships": 2, "ingestion": 1,
              "metadata_allowed": 5, "metadata_denied": 2, "read_denied": 8,
              "filter_rejected": 2, "verified": 4, "released": 2, "server_write": 2,
              "custody_allowed": 4, "custody_denied": 1}
    require(all(counts[key] >= floor for key, floor in floors.items()), "Required audit observations missing")
    print("PASS: read-only operator audit checks (no general audit HTTP endpoint exists)", flush=True)


def run(jar, java):
    require(jar.is_file(), "Build the executable application JAR first")
    require(shutil.which(java) is not None, "Java executable unavailable")
    check_java(java)
    require(shutil.which("docker") is not None, "Docker CLI unavailable")
    command(["docker", "image", "inspect", IMAGE])
    runtime_parent = ROOT / "tmp"
    runtime_parent.mkdir(exist_ok=True)
    runtime = Path(tempfile.mkdtemp(prefix="vault-demo-", dir=runtime_parent))
    private_directory(runtime)
    storage = runtime / "storage"
    private_directory(storage)
    print(f"Private runtime diagnostics: {runtime}", flush=True)
    run_id = uuid.uuid4().hex
    name = "vault-demo-" + run_id
    env = child_environment()
    db_env = {"POSTGRES_DB": "evidence_vault", "POSTGRES_USER": "vault_admin",
              "POSTGRES_PASSWORD": secrets.token_urlsafe(32), "DB_USERNAME": "vault_runtime",
              "DB_PASSWORD": secrets.token_urlsafe(32), "DB_MIGRATION_USERNAME": "vault_migrator",
              "DB_MIGRATION_PASSWORD": secrets.token_urlsafe(32)}
    app_env = {**env, **{key: value for key, value in db_env.items() if key.startswith("DB_")}}
    process = None
    container = None
    try:
        args = ["docker", "run", "--detach", "--rm", "--pull=never", "--name", name,
                "--label", f"{LABEL}={run_id}", "--publish", "127.0.0.1::5432",
                "--tmpfs", "/var/lib/postgresql/data:rw,nosuid,noexec,size=512m",
                "--mount", f"type=bind,source={ROOT / 'docker/postgres/init.sql'},target=/docker-entrypoint-initdb.d/10-vault.sql,readonly"]
        for key in db_env:
            args.extend(["--env", key])
        container = command(args + [IMAGE], env={**env, **db_env})
        require(re.fullmatch(r"[0-9a-f]{64}", container), "Unexpected Docker container identity")
        port = command(["docker", "port", container, "5432/tcp"])
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]+", port), "Database must bind only to loopback")
        app_env["DB_URL"] = f"jdbc:postgresql://{port}/evidence_vault"
        # Wait for the final TCP server, not the temporary init-only Unix socket server.
        ready = False
        for _ in range(60):
            result = subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
                                     "-U", "vault_admin", "-d", "evidence_vault"], capture_output=True, timeout=10)
            if result.returncode == 0:
                ready = True
                break
            time.sleep(1)
        require(ready, "Isolated PostgreSQL did not become ready")
        credentials = {name: secrets.token_urlsafe(32) for name in
                       ("demo-admin", "demo-first", "demo-second", "demo-auditor")}
        for username, role in (("demo-admin", "ADMIN"), ("demo-first", "INVESTIGATOR"),
                               ("demo-second", "INVESTIGATOR"), ("demo-auditor", "AUDITOR")):
            provision_env = {**app_env, "VAULT_PROVISION_ENABLED": "true",
                             "SPRING_MAIN_WEB_APPLICATION_TYPE": "none",
                             "VAULT_PROVISION_USERNAME": username, "VAULT_PROVISION_ROLE": role,
                             "VAULT_PROVISION_PASSWORD": credentials[username]}
            with (runtime / f"provision-{role.lower()}-{username}.log").open("wb") as log:
                result = subprocess.run([java, "-jar", str(jar)], env=provision_env,
                                        stdout=log, stderr=subprocess.STDOUT, timeout=120, cwd=ROOT)
            require(result.returncode == 0, "Offline provisioning failed; inspect private log")
        print("PASS: supported offline provisioning (initial ADMIN, two investigators, AUDITOR)", flush=True)
        app_env.update({"VAULT_EVIDENCE_STORAGE": str(storage), "VAULT_EVIDENCE_KEY_ID": "ephemeral-demo",
                        "VAULT_EVIDENCE_KEY_BASE64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
                        "SERVER_ADDRESS": "127.0.0.1", "SERVER_PORT": "0", "SESSION_COOKIE_SECURE": "false"})
        app_log = runtime / "application.log"
        with app_log.open("wb") as log:
            process = subprocess.Popen([java, "-jar", str(jar)], env=app_env,
                                       stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        base = None
        for _ in range(120):
            require(process.poll() is None, "Application exited; inspect private application log")
            match = re.search(r"Tomcat started on port (\d+)", app_log.read_text(encoding="utf-8", errors="replace"))
            if match:
                base = "http://127.0.0.1:" + match[1]
                break
            time.sleep(1)
        require(base is not None, "Application startup timed out")
        require(Client(base).json("GET", "/actuator/health") == {"status": "UP"}, "Aggregate health failed")
        case_id, evidence_id = lifecycle(base, credentials)
        audit_checks(container, case_id, evidence_id)
        print("PASS: complete real-HTTP lifecycle and all expected security denials", flush=True)
    finally:
        cleanup_resources(process, name, run_id, sys.exception())


def cleanup_container(name, run_id):
    # Successful daemon enumeration, not a failed inspect, proves absence.
    require(re.fullmatch(r"[0-9a-f]{32}", run_id) and name == "vault-demo-" + run_id,
            "Invalid cleanup resource identity")

    def locate():
        output = command(["docker", "ps", "--all", "--no-trunc", "--filter",
                          f"name=^{name}$", "--format", "{{.ID}}"])
        if not output:
            return None
        require(re.fullmatch(r"[0-9a-f]{64}", output), "Ambiguous cleanup resource identity")
        return output

    identity = locate()
    if identity is not None:
        label = command(["docker", "inspect", "--format",
                         '{{ index .Config.Labels "' + LABEL + '" }}', identity])
        require(label == run_id, "Cleanup refused: container ownership label mismatch")
        # Use the inspected immutable ID, never a name which could be reused.
        command(["docker", "stop", "--time", "10", identity], timeout=30)
        require(locate() is None, "Container remains after cleanup")
    print("CLEANUP: confirmed this run's container is absent; temporary database discarded", flush=True)


def cleanup_resources(process, name, run_id, original_error=None):
    failures = []
    try:
        try:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
        except Exception:
            failures.append("Java shutdown could not be confirmed")
            print("WARNING: Java shutdown could not be confirmed", file=sys.stderr)
    finally:
        try:
            cleanup_container(name, run_id)
        except Exception:
            # Only locally generated, validated identifiers reach diagnostics.
            resource = name if re.fullmatch(r"vault-demo-[0-9a-f]{32}", name) else "invalid demo identity"
            failures.append("Docker cleanup could not be confirmed")
            print(f"WARNING: Docker cleanup could not be confirmed for {resource}", file=sys.stderr)
    if failures and original_error is None:
        raise DemoFailure("; ".join(failures)) from None
    # An active original exception continues unwinding; cleanup warnings are separate.
    if not failures:
        print("CLEANUP: private diagnostics and ciphertext retained; runtime secrets were not saved", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, default=ROOT / "target/secure-digital-evidence-vault-0.0.1-SNAPSHOT.jar")
    parser.add_argument("--java", default=str(Path(os.environ["JAVA_HOME"]) / "bin/java")
                        if os.environ.get("JAVA_HOME") else "java")
    args = parser.parse_args()
    try:
        run(args.jar.resolve(), args.java)
    except KeyboardInterrupt:
        print("FAIL: interrupted; inspect cleanup output", file=sys.stderr)
        return 1
    except (DemoFailure, OSError, ValueError, KeyError, subprocess.SubprocessError):
        # Exception strings can contain input, headers or tool output. Never echo them.
        # DemoFailure is constructed only from fixed diagnostics and HTTP route/status data.
        error = sys.exception()
        message = str(error) if isinstance(error, DemoFailure) else "Unexpected demo failure; inspect private diagnostics"
        print("FAIL: " + message, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
