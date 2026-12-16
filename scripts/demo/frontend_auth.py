#!/usr/bin/env python3
"""Opt-in real browser/auth, cases, metadata and upload acceptance; disposable PostgreSQL."""
import argparse
import base64
import json
import hashlib
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from http.cookies import SimpleCookie
from pathlib import Path

from demo import (ROOT, IMAGE, LABEL, Client, DemoFailure, check_java, child_environment,
                  cleanup_resources, command, private_directory, require)
from process_cleanup import run_browser


def seed_case(client):
    # Vite forwards this same Secure session cookie over the trusted loopback
    # backend hop. The fixture explicitly pairs it with a freshly issued CSRF
    # token; server cookie flags and CSRF enforcement stay enabled.
    data, headers = client.call("GET", "/api/auth/csrf")
    token = json.loads(data)
    cookies = SimpleCookie()
    for value in headers.get_all("Set-Cookie", []):
        cookies.load(value)
    session = cookies.get("JSESSIONID")
    require(session is not None and session["secure"] and session["httponly"]
            and session["samesite"].lower() == "strict", "Fixture requires secure CSRF session")
    require(token.get("headerName") == "X-CSRF-TOKEN" and isinstance(token.get("token"), str)
            and token["token"], "Fixture CSRF contract mismatch")
    data, _ = client.call("POST", "/api/cases", 201,
        json.dumps({"title": "Synthetic browser case", "description": "Synthetic private case description"}).encode(),
        {"Content-Type": "application/json", "Cookie": f"JSESSIONID={session.value}",
         "X-CSRF-TOKEN": token["token"]}, csrf=False)
    case = json.loads(data)
    require(set(case) == {"id", "title", "description", "responsibleInvestigator", "createdBy", "createdAt"},
            "Fixture case contract mismatch")
    require(str(uuid.UUID(case["id"])) == case["id"], "Fixture case identity mismatch")
    return case


STAGES = ("HTTPS startup", "browser startup", "real Basic challenge",
          "identity and CSRF bootstrap", "secure cookie attributes", "CSRF session renewal",
          "case creation validation and CSRF", "case creation missing CSRF", "case creation invalid CSRF",
          "case creation field validation", "case creation role denial", "case creation browser CSRF denial", "case creation browser success",
          "case creation challenge", "case creation native authentication", "case creation CSRF authentication challenge",
          "case discovery", "case details", "case missing 404", "case missing 404 body",
          "case nonmember sign-in", "case nonmember list", "case nonmember 404", "case nonmember 404 body",
          "case hidden 404", "case stale response",
          "membership contracts and CSRF", "membership browser success", "membership duplicate",
          "membership access boundaries", "membership challenge", "membership audit",
          "evidence fixtures", "evidence metadata pagination", "evidence authorization", "evidence audit",
          "evidence upload", "evidence upload boundaries", "evidence upload persistence", "evidence download acquisition", "evidence download authorized", "evidence download denials", "evidence download interruption",
          "evidence verification authorized", "evidence verification denials", "evidence verification challenge", "evidence verification interruption and audit", "evidence verification fault observations",
          "custody acquisition", "custody transitions", "custody acknowledgement retries", "custody authorization", "custody audit rollback", "custody history and originals",
          "custody history first page", "custody history pagination", "custody originals",
          "custody authentication monitor",
          "case authentication challenge", "case native authentication challenge", "case authentication monitor",
          "local sign-out", "account switch", "refresh")


def record_browser_result(result, runtime):
    # Never persist captured browser/driver output: optional driver debugging can
    # contain protocol arguments, including synthetic passwords and CSRF values.
    stage = next((stage for stage in STAGES
                 if f"failed at {stage};" in result.stderr), "unknown")
    summary = "PASS: browser acceptance and owned process cleanup\n" if result.returncode == 0 else f"FAIL: browser acceptance at {stage}\n"
    tolerated = re.search(r"^Tolerated cancelled interceptions: ([0-9]{1,6})$", result.stderr, re.MULTILINE)
    if tolerated:
        summary += f"Tolerated cancelled interceptions: {int(tolerated[1])}\n"
    if re.search(r"^Acceptance deadline exceeded$", result.stderr, re.MULTILINE):
        summary += "FAIL: acceptance deadline exceeded\n"
    for name, seconds in re.findall(r"^Stage elapsed: ([A-Za-z0-9 -]{1,80}): ([0-9]{1,4}\.[0-9]) s$", result.stderr, re.MULTILINE):
        if name in STAGES:
            summary += f"Stage elapsed: {name}: {seconds} s\n"
    custody_step = re.search(r"^Custody assertion failed: custody authorization/(custody-authz-[0-9]{2})$", result.stderr, re.MULTILINE)
    if result.returncode != 0 and custody_step:
        summary += f"FAIL: custody assertion {custody_step[1]}\n"
        print(f"FAIL: custody assertion {custody_step[1]}", flush=True)
    race = re.search(r"^Custody race statuses: ([0-9]{3}),([0-9]{3})$", result.stderr, re.MULTILINE)
    if result.returncode != 0 and race:
        summary += f"FAIL: custody race statuses (accept,cancel): {race[1]},{race[2]}\n"
        print(f"FAIL: custody race statuses (accept,cancel): {race[1]},{race[2]}", flush=True)
    (runtime / "browser.log").write_text(summary, encoding="utf-8")
    custody_flags = re.search(r"^Custody invariant flags \(events,denial,conflict,byte-audit,original-rows,ciphertext\): ([01]{6})$", result.stderr, re.MULTILINE)
    if result.returncode != 0 and custody_flags:
        print("FAIL: custody invariant flags (events,denial,conflict,byte-audit,original-rows,ciphertext): " + custody_flags[1], flush=True)
    mismatch = re.search(r"^Creation status mismatch: expected ([1-5][0-9]{2}), received ([1-5][0-9]{2})$", result.stderr, re.MULTILINE)
    if result.returncode != 0 and mismatch:
        print(f"FAIL: creation HTTP status expected {mismatch[1]}, received {mismatch[2]}", flush=True)
    verification_status = re.search(r"^Verification status mismatch: expected ([1-5][0-9]{2}), received ([1-5][0-9]{2})$", result.stderr, re.MULTILINE)
    if result.returncode != 0 and verification_status:
        print(f"FAIL: verification HTTP status expected {verification_status[1]}, received {verification_status[2]}", flush=True)
    require(result.returncode == 0, f"Real browser authentication failed at {stage}")


def build_backend(jar, java):
    # Build from a clean committed backend input set; frontend work may be dirty.
    revision = command(['git', 'rev-parse', 'HEAD'])
    require(re.fullmatch(r'[0-9a-f]{40}', revision), 'Invalid source revision')
    backend_paths = ['src', 'pom.xml', '.mvn', 'mvnw', 'mvnw.cmd']
    require(not command(['git', 'status', '--porcelain=v1', '--untracked-files=all', '--', *backend_paths]),
            'Backend build inputs must match the selected revision')
    environment = child_environment()
    selected_java = shutil.which(java) or java
    environment['JAVA_HOME'] = str(Path(selected_java).resolve().parents[1])
    wrapper = str(ROOT / ('mvnw.cmd' if sys.platform == 'win32' else 'mvnw'))
    args = [wrapper] if sys.platform == 'win32' else ['sh', wrapper]
    (ROOT / 'logs').mkdir(exist_ok=True)
    # A clean build excludes stale compiler outputs. Preserve the preceding test
    # reports outside target before invoking this optional acceptance build.
    with (ROOT / 'logs/frontend-acceptance-build.log').open('wb') as log:
        result = subprocess.run(args + ['--batch-mode', '--no-transfer-progress', '-DskipTests', 'clean', 'package'],
                                cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, timeout=300)
    require(result.returncode == 0 and jar.is_file(), 'Acceptance backend build failed; inspect private build log')
    require(command(['git', 'rev-parse', 'HEAD']) == revision and
            not command(['git', 'status', '--porcelain=v1', '--untracked-files=all', '--', *backend_paths]),
            'Backend inputs changed during acceptance build')
    return {'sourceRevision': revision, 'executableSha256': hashlib.sha256(jar.read_bytes()).hexdigest(),
            'backendInputsClean': True, 'build': 'JDK 21 Maven package from selected committed backend inputs'}


def run(jar, java, build=False):
    check_java(java)
    provenance = build_backend(jar, java) if build else None
    require(jar.is_file(), "Build the executable application JAR first")
    # Never connect the test frontend to an already running API or frontend.
    for port in (8080, 5173):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", port))
    command(["docker", "image", "inspect", IMAGE])
    parent = ROOT / "tmp"
    parent.mkdir(exist_ok=True)
    runtime = Path(tempfile.mkdtemp(prefix="vault-frontend-auth-", dir=parent))
    private_directory(runtime)
    if provenance:
        (runtime / 'backend-provenance.json').write_text(json.dumps(provenance, indent=2) + '\n', encoding='utf-8')
        print('PASS: backend rebuilt from source ' + provenance['sourceRevision'] + '; SHA-256 ' + provenance['executableSha256'], flush=True)
    storage = runtime / "storage"
    private_directory(storage)
    print(f"Private runtime diagnostics: {runtime}", flush=True)
    run_id = uuid.uuid4().hex
    name = "vault-demo-" + run_id
    env = child_environment()
    database = {"POSTGRES_DB": "evidence_vault", "POSTGRES_USER": "vault_admin",
                "POSTGRES_PASSWORD": secrets.token_urlsafe(32), "DB_USERNAME": "vault_runtime",
                "DB_PASSWORD": secrets.token_urlsafe(32), "DB_MIGRATION_USERNAME": "vault_migrator",
                "DB_MIGRATION_PASSWORD": secrets.token_urlsafe(32)}
    app_env = {**env, **{key: value for key, value in database.items() if key.startswith("DB_")}}
    process = None
    try:
        args = ["docker", "run", "--detach", "--rm", "--pull=never", "--name", name,
                "--label", f"{LABEL}={run_id}", "--publish", "127.0.0.1::5432",
                "--tmpfs", "/var/lib/postgresql/data:rw,nosuid,noexec,size=512m",
                "--mount", f"type=bind,source={ROOT / 'docker/postgres/init.sql'},target=/docker-entrypoint-initdb.d/10-vault.sql,readonly"]
        for key in database:
            args.extend(["--env", key])
        container = command(args + [IMAGE], env={**env, **database})
        require(re.fullmatch(r"[0-9a-f]{64}", container), "Unexpected container identity")
        port = command(["docker", "port", container, "5432/tcp"])
        require(re.fullmatch(r"127\.0\.0\.1:[0-9]+", port), "Database must bind to loopback")
        app_env["DB_URL"] = f"jdbc:postgresql://{port}/evidence_vault"
        for _ in range(60):
            ready = subprocess.run(["docker", "exec", container, "pg_isready", "-h", "127.0.0.1",
                                    "-U", "vault_admin", "-d", "evidence_vault"], capture_output=True, timeout=10)
            if ready.returncode == 0:
                break
            time.sleep(1)
        else:
            raise DemoFailure("Isolated PostgreSQL readiness timed out")
        credentials = []
        for username, role in (("synthetic-admin", "ADMIN"), ("synthetic-investigator", "INVESTIGATOR"),
                               ("synthetic-analyst", "ANALYST"), ("synthetic-other", "INVESTIGATOR"),
                               ("synthetic-auditor", "AUDITOR"), ("synthetic-download-nonmember", "INVESTIGATOR")):
            password = secrets.token_urlsafe(32)
            credentials.append({"username": username, "password": password, "role": role})
            provision = {**app_env, "VAULT_PROVISION_ENABLED": "true", "SPRING_MAIN_WEB_APPLICATION_TYPE": "none",
                         "VAULT_PROVISION_USERNAME": username, "VAULT_PROVISION_ROLE": role, "VAULT_PROVISION_PASSWORD": password}
            with (runtime / f"provision-{username}.log").open("wb") as log:
                result = subprocess.run([java, "-jar", str(jar)], env=provision, stdout=log,
                                        stderr=subprocess.STDOUT, timeout=120, cwd=ROOT)
            require(result.returncode == 0, "Synthetic provisioning failed; inspect private log")
        print("PASS: isolated synthetic identity provisioning", flush=True)
        app_env.update({"VAULT_EVIDENCE_STORAGE": str(storage), "VAULT_EVIDENCE_KEY_ID": "ephemeral-auth-test",
                        "VAULT_EVIDENCE_KEY_BASE64": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
                        "SERVER_ADDRESS": "127.0.0.1", "SERVER_PORT": "8080", "SESSION_COOKIE_SECURE": "true"})
        app_log = runtime / "application.log"
        with app_log.open("wb") as log:
            process = subprocess.Popen([java, "-jar", str(jar)], env=app_env, stdout=log, stderr=subprocess.STDOUT, cwd=ROOT)
        for _ in range(120):
            require(process.poll() is None, "Application exited; inspect private log")
            if not re.search(r"Tomcat started on port 8080\b", app_log.read_text(encoding="utf-8", errors="replace")):
                time.sleep(1)
                continue
            try:
                if Client("http://127.0.0.1:8080").json("GET", "/actuator/health") == {"status": "UP"}:
                    break
            except DemoFailure:
                pass
            time.sleep(1)
        else:
            raise DemoFailure("Backend readiness timed out")
        print("PASS: backend ready with Secure cookies enabled", flush=True)
        case = seed_case(Client("http://127.0.0.1:8080", credentials[1]["username"], credentials[1]["password"]))
        print("PASS: synthetic case fixture through authenticated CSRF-protected API", flush=True)
        # Private pipe only; no credentials in argv, environment, fixtures or reports.
        # No imported test code or children can run until Python has attached the
        # runner to its ownership scope and releases the one-byte stdin gate.
        bootstrap = ("import {readSync} from 'node:fs'; const gate=Buffer.alloc(1);"
                     "if(readSync(0,gate,0,1,null)!==1||gate[0]!==33)process.exit(1);"
                     "await import('./tests/integration/authentication.mjs')")
        result = run_browser(["node", "--input-type=module", "--eval", bootstrap],
                             cwd=ROOT / "frontend", env=env,
                             input_text='!' + json.dumps({"accounts": credentials, "case": case,
                                 "missingId": str(uuid.uuid4()), "container": container, "storage": str(storage.resolve()),
                                 "evidenceKey": app_env["VAULT_EVIDENCE_KEY_BASE64"]}), timeout=360)
        record_browser_result(result, runtime)
        print("PASS: real HTTPS browser authentication, cases, grants, metadata, download bytes/permissions/immutable storage/read audit, verification outcomes/roles/CSRF/revocation/immutable originals/required audit, upload/replay/conflict/hash/encrypted persistence/audit, custody transitions/explicit expiry/pagination/conflicts/exact retries/required audit/unchanged originals/no byte access, Basic challenges, cookies, CSRF, account switch and local sign-out", flush=True)
    finally:
        cleanup_resources(process, name, run_id, sys.exception())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--jar", type=Path, default=ROOT / "target/secure-digital-evidence-vault-0.0.1-SNAPSHOT.jar")
    parser.add_argument("--java", default="java")
    parser.add_argument("--build-backend", action="store_true", help="Rebuild from clean committed backend inputs and record sanitized provenance")
    options = parser.parse_args()
    try:
        run(options.jar.resolve(), options.java, options.build_backend)
    except (DemoFailure, OSError, subprocess.SubprocessError) as error:
        message = str(error) if isinstance(error, DemoFailure) else type(error).__name__
        raise SystemExit(f"Frontend authentication acceptance failed: {message}") from None
