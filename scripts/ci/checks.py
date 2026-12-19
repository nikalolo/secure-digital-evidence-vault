"""Local/Actions checks. Raw diagnostics stay ignored; publish only allowlisted summaries."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tarfile
import urllib.request
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[2]
# Baseline coverage floors: increasing coverage needs no change; reductions require review.
SUITES = {
    "config.SecurityConfigurationTests": ("surefire", 6),
    "evidence.EvidenceCryptoTests": ("surefire", 8),
    "evidence.PrivateEvidenceStorageTests": ("surefire", 7),
    "evidence.CustodyServiceTests": ("surefire", 5),
    "EvidenceVaultApplicationIT": ("failsafe", 7),
    "AuthenticationIT": ("failsafe", 14),
    "CaseAccessIT": ("failsafe", 13),
    "IdentityProvisioningIT": ("failsafe", 2),
    "EvidenceIngestionIT": ("failsafe", 24),
    "EvidenceReadIT": ("failsafe", 25),
    "CustodyIT": ("failsafe", 26),
    "MembershipConcurrencyIT": ("failsafe", 19),
    "EvidenceMetadataIT": ("failsafe", 31),
    "CommitFailureIT": ("failsafe", 7),
}
PREFIX = "io.github.secureevidence.vault."
TOOLS = {
    "gitleaks": {
        "version": "8.30.1",
        "Linux": ("gitleaks_8.30.1_linux_x64.tar.gz", "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb"),
        "Windows": ("gitleaks_8.30.1_windows_x64.zip", "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"),
        "repository": "gitleaks/gitleaks",
    },
    "osv-scanner": {
        "version": "2.7.0",
        "Linux": ("osv-scanner_linux_amd64", "160c6253e2922e9e0a6a9771c5c4c40a4b3c6090b34a3cdd5e80c96cc2e4218b"),
        "Windows": ("osv-scanner_windows_amd64.exe", "9964ed64ec9a387391eb4cc006ad5c531154821aef29b793e02c448de4686438"),
        "repository": "google/osv-scanner",
    },
}


def publish(name, lines):
    text = "\n".join(lines) + "\n"
    destination = ROOT / "target/ci" / (name + ".md")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(text, encoding="utf-8")
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as stream:
            stream.write(text)


def run(command, log, env=None):
    log = ROOT / "logs" / log
    log.parent.mkdir(exist_ok=True)
    with log.open("w", encoding="utf-8") as stream:
        if os.name != "nt":
            log.chmod(0o600)
        return subprocess.run(command, cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT,
                              env=env, check=False).returncode


def maven(arguments):
    wrapper = ROOT / ("mvnw.cmd" if os.name == "nt" else "mvnw")
    # sh handles the committed non-executable wrapper on a clean Linux checkout.
    return ([str(wrapper)] if os.name == "nt" else ["sh", str(wrapper)]) + [
        "--batch-mode", "--no-transfer-progress", "-Dstyle.color=never", *arguments]


def reports(target):
    lines = ["## Maven test results", "", "| Suite | Tests | Failures | Errors | Skips |",
             "| --- | ---: | ---: | ---: | ---: |"]
    seen, problems = set(), []
    for kind in ("surefire", "failsafe"):
        for path in sorted((target / (kind + "-reports")).glob("TEST-*.xml")):
            try:
                suite = ET.parse(path).getroot()
                counts = [int(suite.get(key, "0")) for key in ("tests", "failures", "errors", "skipped")]
                if min(counts) < 0 or len(suite.findall("testcase")) != counts[0]:
                    raise ValueError("Inconsistent counts")
            except (ET.ParseError, ValueError, OSError):
                problems.append("Malformed or inconsistent test report.")
                continue
            full_name = suite.get("name", "")
            name = full_name.removeprefix(PREFIX)
            # Never emit arbitrary XML text, exception messages, properties or output.
            safe_name = name if name in SUITES else "Additional suite"
            lines.append("| " + safe_name + " | " + " | ".join(map(str, counts)) + " |")
            if full_name == PREFIX + name and name in SUITES:
                if (name, kind) in seen:
                    problems.append("Duplicate baseline suite.")
                seen.add((name, kind))
                expected_kind, minimum = SUITES[name]
                if kind != expected_kind or counts[0] < minimum:
                    problems.append("Baseline coverage floor not met: " + name)
            if counts[0] == 0 or any(counts[1:]):
                problems.append("Failed, empty or skipped test suite: " + safe_name)
            for case in suite.findall("testcase"):
                status = next((tag for tag in ("failure", "error", "skipped") if case.find(tag) is not None), None)
                if status:
                    # Strip parameter values: only Java method identifiers are publishable.
                    match = re.match(r"[A-Za-z_$][A-Za-z0-9_$]*", case.get("name", ""))
                    method = match.group() if match and name in SUITES else "test"
                    problems.append(safe_name + "." + method + ": " + status)
    for name, (kind, _) in SUITES.items():
        if (name, kind) not in seen:
            problems.append("Required suite missing: " + name)
    lines += ["", *["- " + problem for problem in problems]]
    return lines, not problems


def verify(extra):
    result = run(maven([*extra, "clean", "verify"]), "maven-verify.log")
    lines, passed = reports(ROOT / "target")
    lines += ["", "Maven lifecycle: " + ("PASS" if result == 0 else "FAIL"),
              "Coverage/report gate: " + ("PASS" if passed else "FAIL"),
              "Raw diagnostics: logs/maven-verify.log and target/*-reports (never uploaded).",
              "See docs/ci-security.md for failure diagnosis."]
    if result:
        diagnostic = (ROOT / "logs/maven-verify.log").read_text(encoding="utf-8", errors="replace")
        known = len(lines)
        for marker, hint in [
            ("Could not resolve", "Dependency/plugin resolution failed; check Maven Central/network access."),
            ("could not be resolved", "Dependency/plugin resolution failed; check Maven Central/network access."),
            ("spotless:apply", "Java formatting check failed; run the Maven wrapper with spotless:apply and review the diff."),
            ("COMPILATION ERROR", "Compilation failed; reproduce locally and inspect compiler diagnostics."),
            ("Could not find a valid Docker environment", "Docker discovery failed; check engine access and user-level Testcontainers settings."),
            ("There are test failures", "Tests failed; use the method names above to locate the regression."),
            ("Failed to execute goal", "A Maven goal failed; reproduce the full lifecycle locally for private diagnostics."),
        ]:
            if marker in diagnostic and hint not in lines:
                lines.append(hint)
        if len(lines) == known:
            lines.append("No known failure pattern matched; reproduce the full lifecycle locally for private diagnostics.")
    publish("test-summary", lines)
    return 0 if result == 0 and passed else 1


def install(name):
    spec = TOOLS[name]
    if platform.machine().lower() not in ("amd64", "x86_64"):
        raise ValueError("Only x86-64 scanner binaries are pinned")
    asset, expected = spec[platform.system()]
    url = f"https://github.com/{spec['repository']}/releases/download/v{spec['version']}/{asset}"
    directory = ROOT / ".ci-tools" / name / spec["version"]
    directory.mkdir(parents=True, exist_ok=True)
    archive = directory / asset
    if not archive.exists() or hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        request = urllib.request.Request(url, headers={"User-Agent": "vault-ci"})
        with urllib.request.urlopen(request, timeout=120) as response:
            data = response.read()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError("Scanner checksum mismatch")
        archive.write_bytes(data)
    data = archive.read_bytes()
    binary_name = name + (".exe" if os.name == "nt" else "")
    if asset.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(data)) as source:
            data = source.read(binary_name)
    elif asset.endswith(".tar.gz"):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as source:
            data = source.extractfile(binary_name).read()
    binary = directory / binary_name
    binary.write_bytes(data)
    binary.chmod(0o700)
    return str(binary)


def secrets():
    shallow = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=ROOT,
                             stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    if shallow.stdout.strip() != b"false":
        raise ValueError("Full history required for secret scanning")
    binary = install("gitleaks")
    environment = os.environ.copy()
    # No caller configuration can silently narrow the pinned default rules.
    environment.pop("GITLEAKS_CONFIG", None)
    environment.pop("GITLEAKS_CONFIG_TOML", None)
    output = ROOT / "target/ci"
    output.mkdir(parents=True, exist_ok=True)
    base = [binary, "--redact=100", "--no-banner", "--no-color", "--ignore-gitleaks-allow",
            "--report-format=json"]
    history = run([*base, "--report-path=target/ci/secrets-history.json", "git",
                   "--log-opts=--all --full-history --diff-merges=separate", "."],
                  "gitleaks-history.log", environment)
    history_findings = json.loads((output / "secrets-history.json").read_text(encoding="utf-8"))
    if not isinstance(history_findings, list):
        raise ValueError("Invalid secret scan report")
    # Scan the tracked worktree too, so local uncommitted edits are checked without build output.
    tracked = subprocess.run(["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
                             cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True).stdout
    import tempfile
    import shutil
    with tempfile.TemporaryDirectory(prefix="vault-secret-scan-") as temporary:
        for entry in tracked.decode("utf-8").split("\0"):
            if not entry:
                continue
            path = Path(entry)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError("Unsafe tracked path")
            source = ROOT / path
            if source.is_symlink():
                raise ValueError("Symlinked scan input")
            if source.is_file():
                destination = Path(temporary) / path
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, destination)
        worktree = run([*base, "--report-path=" + str(output / "secrets-worktree.json"), "dir", temporary],
                       "gitleaks-worktree.log", environment)
    worktree_findings = json.loads((output / "secrets-worktree.json").read_text(encoding="utf-8"))
    if not isinstance(worktree_findings, list):
        raise ValueError("Invalid secret scan report")
    history_ok = history == 0 and not history_findings
    worktree_ok = worktree == 0 and not worktree_findings
    publish("secrets-summary", ["## Secret scanning", "", "Gitleaks 8.30.1 (SHA-256 verified).",
            "Full fetched Git history: " + ("PASS" if history_ok else "FAIL"),
            "Tracked/unignored worktree: " + ("PASS" if worktree_ok else "FAIL"),
            "Findings and scanner errors fail the check. Redacted diagnostics stay local in logs/ and target/ci/."])
    return 0 if history_ok and worktree_ok else 1


def dependencies(extra):
    result = run(maven([*extra, "org.cyclonedx:cyclonedx-maven-plugin:2.9.3:makeAggregateBom",
                        "-DincludeTestScope=true", "-DoutputFormat=json"]), "sbom.log")
    if result:
        raise ValueError("SBOM generation failed")
    bom = json.loads((ROOT / "target/bom.json").read_text(encoding="utf-8"))
    packages = [c for c in bom.get("components", []) if c.get("purl", "").startswith("pkg:maven/")]
    if not packages or any(not c.get("version") for c in packages):
        raise ValueError("No versioned Maven components in SBOM")
    result = run([install("osv-scanner"), "scan", "source", "--lockfile=target/bom.json",
                  "--all-packages", "--all-vulns", "--format=json", "--output-file=target/ci/osv.json"], "osv.log")
    data = json.loads((ROOT / "target/ci/osv.json").read_text(encoding="utf-8"))
    scanned = [p for group in data.get("results", []) for p in group.get("packages", [])]
    expected_purls = {package["purl"] for package in packages}
    scanned_purls = {package.get("package", {}).get("purl") for package in scanned}
    if not expected_purls.issubset(scanned_purls):
        raise ValueError("OSV did not report every SBOM Maven component")
    findings = [v for package in scanned for v in package.get("vulnerabilities", [])]
    passed = result == 0 and not findings
    lines = ["## Dependency vulnerability scanning", "", "OSV-Scanner 2.7.0 (SHA-256 verified).",
             f"SBOM Maven components: {len(packages)}; scanned packages: {len(scanned)}.",
             "Includes resolved transitive, runtime and test dependencies.", "",
             "Result: " + ("PASS" if passed else "FAIL (findings or scanner error)"), ""]
    for package in scanned:
        for vulnerability in package.get("vulnerabilities", []):
            identifier = vulnerability.get("id", "")
            if re.fullmatch(r"[A-Za-z0-9-]{1,100}", identifier):
                lines.append(f"- [{identifier}](https://osv.dev/vulnerability/{identifier})")
    lines += ["", "Full local report: target/ci/osv.json; diagnostics: logs/osv.log and logs/sbom.log."]
    publish("dependencies-summary", lines)
    return 0 if passed else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("check", choices=["verify", "reports", "secrets", "dependencies"])
    parser.add_argument("maven_args", nargs="*")
    args = parser.parse_args()
    try:
        if args.check == "verify":
            return verify(args.maven_args)
        if args.check == "reports":
            lines, passed = reports(ROOT / "target")
            publish("test-summary", lines)
            return 0 if passed else 1
        if args.check == "secrets":
            return secrets()
        (ROOT / "target/ci").mkdir(parents=True, exist_ok=True)
        return dependencies(args.maven_args)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError, tarfile.TarError, zipfile.BadZipFile):
        # Exception strings can include URLs, output or paths containing sensitive values.
        publish(args.check + "-summary", ["## Check failed", "", "Infrastructure, download, checksum or report error.",
                "Check local ignored logs/ and target/ci/; do not paste raw diagnostics into public logs.",
                "No failed check is treated as a pass. See docs/ci-security.md."])
        return 1


if __name__ == "__main__":
    sys.exit(main())
