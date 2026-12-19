"""CI gate regressions. The real merge test installs the checksum-pinned Gitleaks CLI."""
import contextlib
import io
import json
import os
from pathlib import Path
import secrets
import string
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import checks


def synthetic_token():
    return "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.target = Path(self.temporary.name) / "target"
        self.paths = {}
        for name, (kind, count) in checks.SUITES.items():
            directory = self.target / (kind + "-reports")
            directory.mkdir(parents=True, exist_ok=True)
            suite = ET.Element("testsuite", name=checks.PREFIX + name, tests=str(count),
                               failures="0", errors="0", skipped="0")
            for i in range(count):
                ET.SubElement(suite, "testcase", name="testMethod" + str(i))
            path = directory / ("TEST-" + name + ".xml")
            ET.ElementTree(suite).write(path)
            self.paths[name] = path

    def test_accepts_complete_baseline(self):
        lines, passed = checks.reports(self.target)
        self.assertTrue(passed)
        # literal on purpose: changing a floor must also be a visible change here
        self.assertEqual(194, sum(count for _, count in checks.SUITES.values()))
        for name, (_, count) in checks.SUITES.items():
            self.assertIn(f"| {name} | {count} | 0 | 0 | 0 |", lines)

    def test_rejects_each_missing_suite(self):
        for name, path in self.paths.items():
            with self.subTest(suite=name):
                original = path.read_bytes()
                path.unlink()
                lines, passed = checks.reports(self.target)
                path.write_bytes(original)
                self.assertFalse(passed)
                self.assertIn("- Required suite missing: " + name, lines)

    def test_rejects_skip_failure_error_and_inconsistent_counts(self):
        path = self.paths["EvidenceVaultApplicationIT"]
        original = path.read_bytes()
        for attribute, element in [("skipped", "skipped"), ("failures", "failure"), ("errors", "error")]:
            with self.subTest(attribute=attribute):
                tree = ET.ElementTree(ET.fromstring(original))
                tree.getroot().set(attribute, "1")
                ET.SubElement(tree.getroot().find("testcase"), element)
                tree.write(path)
                self.assertFalse(checks.reports(self.target)[1])
        tree = ET.ElementTree(ET.fromstring(original))
        tree.getroot().set("tests", str(checks.SUITES["EvidenceVaultApplicationIT"][1] + 1))
        tree.write(path)
        lines, passed = checks.reports(self.target)
        self.assertFalse(passed)
        self.assertIn("- Malformed or inconsistent test report.", lines)

    def test_rejects_reduced_coverage_even_when_remaining_tests_pass(self):
        for name, path in self.paths.items():
            with self.subTest(suite=name):
                original = path.read_bytes()
                tree = ET.parse(path)
                tree.getroot().set("tests", str(checks.SUITES[name][1] - 1))
                tree.getroot().remove(tree.getroot().findall("testcase")[-1])
                tree.write(path)
                lines, passed = checks.reports(self.target)
                path.write_bytes(original)
                self.assertFalse(passed)
                self.assertIn("- Baseline coverage floor not met: " + name, lines)

    def test_rejects_malformed_empty_and_wrong_engine_reports(self):
        path = self.paths["EvidenceVaultApplicationIT"]
        original = path.read_bytes()
        for content in [b"<invalid", b'<testsuite name="unknown" tests="0"/>']:
            path.write_bytes(content)
            self.assertFalse(checks.reports(self.target)[1])
        destination = self.target / "surefire-reports" / path.name
        destination.write_bytes(original)
        path.unlink()
        self.assertFalse(checks.reports(self.target)[1])

    def test_never_publishes_messages_properties_output_or_parameter_values(self):
        path = self.paths["EvidenceVaultApplicationIT"]
        tree = ET.parse(path)
        suite = tree.getroot()
        suite.set("failures", "1")
        case = suite.find("testcase")
        case.set("name", "testMethod(secret-canary)")
        ET.SubElement(case, "failure", message="secret-canary").text = "secret-canary"
        ET.SubElement(suite, "system-out").text = "secret-canary"
        ET.SubElement(suite, "properties").text = "secret-canary"
        tree.write(path)
        lines, passed = checks.reports(self.target)
        self.assertFalse(passed)
        self.assertNotIn("secret-canary", "\n".join(lines))
        self.assertIn("testMethod: failure", "\n".join(lines))

    def test_formatting_failure_names_the_fix(self):
        (self.target.parent / "logs").mkdir()
        (self.target.parent / "logs/maven-verify.log").write_text("Run 'mvn spotless:apply' to fix secret-canary")
        with patch.object(checks, "ROOT", self.target.parent), patch.object(checks, "run", return_value=1), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, checks.verify([]))
        self.assertIn("formatting check failed", output.getvalue())
        self.assertNotIn("secret-canary", output.getvalue())

    def test_maven_failure_cannot_be_hidden_by_passing_reports(self):
        (self.target.parent / "logs").mkdir()
        (self.target.parent / "logs/maven-verify.log").write_text("Could not resolve secret-canary")
        with patch.object(checks, "ROOT", self.target.parent), patch.object(checks, "run", return_value=1), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, checks.verify([]))
        self.assertIn("resolution failed", output.getvalue())
        self.assertNotIn("secret-canary", output.getvalue())

    def test_resolution_failure_is_named_once_for_both_maven_wordings(self):
        log = self.target.parent / "logs/maven-verify.log"
        log.parent.mkdir()
        plugin = "Plugin secret-canary or one of its dependencies could not be resolved"
        for text in [plugin, "Could not resolve dependencies\n" + plugin]:
            log.write_text(text)
            with self.subTest(text=text), patch.object(checks, "ROOT", self.target.parent), patch.object(checks, "run", return_value=1), contextlib.redirect_stdout(io.StringIO()) as output:
                self.assertEqual(1, checks.verify([]))
                self.assertEqual(1, output.getvalue().count("resolution failed"))
                self.assertNotIn("No known failure pattern", output.getvalue())
                self.assertNotIn("secret-canary", output.getvalue())

    def test_unrecognized_maven_failure_says_so(self):
        (self.target.parent / "logs").mkdir()
        (self.target.parent / "logs/maven-verify.log").write_text("Killed secret-canary")
        with patch.object(checks, "ROOT", self.target.parent), patch.object(checks, "run", return_value=1), contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(1, checks.verify([]))
        self.assertIn("No known failure pattern", output.getvalue())
        self.assertNotIn("secret-canary", output.getvalue())


class SecurityTests(unittest.TestCase):
    def test_bad_download_checksum_prevents_binary_execution(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(checks, "ROOT", Path(directory)), patch.object(checks.platform, "system", return_value="Linux"), patch.object(checks.platform, "machine", return_value="x86_64"), patch.object(checks.urllib.request, "urlopen") as request:
            request.return_value.__enter__.return_value.read.return_value = b"invalid-binary"
            with self.assertRaisesRegex(ValueError, "checksum"):
                checks.install("osv-scanner")
            self.assertFalse(any(Path(directory).rglob("osv-scanner_linux_amd64")))

    def test_scanner_failure_is_not_converted_to_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target/ci").mkdir(parents=True)
            (root / "target/bom.json").write_text(json.dumps({"components": [{"purl": "pkg:maven/test/example@1", "version": "1"}]}))
            (root / "target/ci/osv.json").write_text(json.dumps({"results": [{"packages": [{"package": {"purl": "pkg:maven/test/example@1"}}]}]}))
            with patch.object(checks, "ROOT", root), patch.object(checks, "run", side_effect=[0, 2]), patch.object(checks, "install", return_value="osv"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(1, checks.dependencies([]))

    def test_empty_or_partial_dependency_scan_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target/ci").mkdir(parents=True)
            (root / "target/bom.json").write_text(json.dumps({"components": [
                {"purl": "pkg:maven/test/first@1", "version": "1"},
                {"purl": "pkg:maven/test/second@1", "version": "1"}]}))
            for packages in [[], [{"package": {"purl": "pkg:maven/test/first@1"}}]]:
                (root / "target/ci/osv.json").write_text(json.dumps({"results": [{"packages": packages}]}))
                with patch.object(checks, "ROOT", root), patch.object(checks, "run", return_value=0), patch.object(checks, "install", return_value="osv"):
                    with self.assertRaisesRegex(ValueError, "every SBOM"):
                        checks.dependencies([])

    def test_findings_fail_even_if_scanner_returns_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "target/ci").mkdir(parents=True)
            (root / "target/bom.json").write_text(json.dumps({"components": [{"purl": "pkg:maven/test/example@1", "version": "1"}]}))
            (root / "target/ci/osv.json").write_text(json.dumps({"results": [{"packages": [
                {"package": {"purl": "pkg:maven/test/example@1"}, "vulnerabilities": [{"id": "GHSA-example"}]}]}]}))
            with patch.object(checks, "ROOT", root), patch.object(checks, "run", return_value=0), patch.object(checks, "install", return_value="osv"), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(1, checks.dependencies([]))


class SecretsWorkflowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="vault-ci-wrapper-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "source.txt").write_text("Safe source\n")
        self.canary = synthetic_token()
        self.reset_scans()
        self.shallow = False
        self.scanner_calls = []
        for patcher in [
            patch.object(checks, "ROOT", self.root),
            patch.object(checks, "install", return_value="gitleaks"),
            patch.object(checks.subprocess, "run", side_effect=self.git_command),
            patch.object(checks, "run", side_effect=self.scanner_command),
        ]:
            patcher.start()
            self.addCleanup(patcher.stop)

    def reset_scans(self):
        self.codes = {"git": 0, "dir": 0}
        self.contents = {"git": "[]", "dir": "[]"}
        self.errors = {}
        self.missing = set()

    def git_command(self, command, **kwargs):
        if command == ["git", "rev-parse", "--is-shallow-repository"]:
            return subprocess.CompletedProcess(command, 0, b"true\n" if self.shallow else b"false\n")
        if command == ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z"]:
            return subprocess.CompletedProcess(command, 0, b"source.txt\0")
        raise AssertionError("Unexpected Git command in isolated wrapper test")

    def scanner_command(self, command, log, env):
        kind = "git" if "git" in command else "dir"
        self.scanner_calls.append((list(command), dict(env)))
        if kind in self.errors:
            raise self.errors[kind]
        report = next(arg.removeprefix("--report-path=") for arg in command if arg.startswith("--report-path="))
        report = self.root / report
        report.parent.mkdir(parents=True, exist_ok=True)
        if kind in self.missing:
            report.unlink(missing_ok=True)
        else:
            report.write_text(self.contents[kind], encoding="utf-8")
        return self.codes[kind]

    def invoke(self):
        output, errors = io.StringIO(), io.StringIO()
        summary = self.root / "step-summary.md"
        with patch.object(sys, "argv", ["checks.py", "secrets"]), patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            result = checks.main()
        published = output.getvalue() + errors.getvalue() + summary.read_text(encoding="utf-8")
        published += "".join(p.read_text(encoding="utf-8") for p in self.root.glob("target/ci/*summary.md"))
        self.assertTrue(self.canary not in published, "Sensitive value escaped safe failure handling")
        return result

    def test_clean_history_and_worktree_succeed(self):
        self.assertEqual(0, self.invoke())
        self.assertEqual(2, len(self.scanner_calls))

    def test_findings_in_either_scan_fail(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.codes[kind] = 1
                self.contents[kind] = json.dumps([{"Secret": self.canary, "Match": self.canary}])
                self.assertEqual(1, self.invoke())

    def test_shallow_repository_fails_before_install_or_scanning(self):
        self.shallow = True
        self.assertEqual(1, self.invoke())
        checks.install.assert_not_called()
        self.assertEqual([], self.scanner_calls)

    def test_nonzero_scanner_status_fails_even_with_empty_reports(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.codes[kind] = 2
                self.assertEqual(1, self.invoke())

    def test_scanner_execution_exceptions_fail(self):
        for kind in ("git", "dir"):
            for error in (FileNotFoundError(self.canary), subprocess.CalledProcessError(2, [self.canary])):
                with self.subTest(scan=kind, error=type(error).__name__):
                    self.reset_scans()
                    self.errors[kind] = error
                    self.assertEqual(1, self.invoke())

    def test_missing_reports_fail_for_either_scan(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.missing.add(kind)
                self.assertEqual(1, self.invoke())

    def test_malformed_json_reports_fail_for_either_scan(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.contents[kind] = self.canary  # Deliberately invalid JSON; never printed.
                self.assertEqual(1, self.invoke())

    def test_non_list_reports_fail_for_either_scan(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.contents[kind] = json.dumps({"unexpected": self.canary})
                self.assertEqual(1, self.invoke())

    def test_findings_fail_even_when_either_scanner_exits_zero(self):
        for kind in ("git", "dir"):
            with self.subTest(scan=kind):
                self.reset_scans()
                self.contents[kind] = json.dumps([{"Secret": self.canary}])
                self.assertEqual(1, self.invoke())

    def test_redaction_history_flags_and_configuration_are_mandatory(self):
        with patch.dict(os.environ, {"GITLEAKS_CONFIG": self.canary, "GITLEAKS_CONFIG_TOML": self.canary}):
            self.assertEqual(0, self.invoke())
        for command, environment in self.scanner_calls:
            self.assertIn("--redact=100", command)
            self.assertIn("--ignore-gitleaks-allow", command)
            self.assertIn("--report-format=json", command)
            self.assertNotIn("GITLEAKS_CONFIG", environment)
            self.assertNotIn("GITLEAKS_CONFIG_TOML", environment)
            if "git" in command:
                self.assertIn("--log-opts=--all --full-history --diff-merges=separate", command)

    def test_download_errors_fail_without_printing_sensitive_exception(self):
        checks.install.side_effect = OSError(self.canary)
        self.assertEqual(1, self.invoke())
        self.assertEqual([], self.scanner_calls)


class MergeHistoryTests(unittest.TestCase):
    def test_merge_only_secret_removed_from_worktree_is_detected_and_redacted(self):
        project = checks.ROOT.resolve()
        binary = checks.install("gitleaks")  # Verified before patching ROOT to the fixture.
        # Do not inherit Git state that could redirect fixture operations to the project.
        environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        environment.pop("GITLEAKS_CONFIG", None)
        environment.pop("GITLEAKS_CONFIG_TOML", None)
        environment.update({"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                            "GIT_AUTHOR_NAME": "CI Fixture", "GIT_AUTHOR_EMAIL": "ci-fixture@example.invalid",
                            "GIT_COMMITTER_NAME": "CI Fixture", "GIT_COMMITTER_EMAIL": "ci-fixture@example.invalid"})

        def project_state():
            return [subprocess.run(["git", "-c", "safe.directory=" + str(project), "-C", str(project), *args], env=environment,
                                   capture_output=True, check=True).stdout
                    for args in (["rev-parse", "HEAD"], ["show-ref"])]

        before = project_state()
        with tempfile.TemporaryDirectory(prefix="vault-ci-merge-") as temporary:
            parent = Path(temporary).resolve()
            repository = parent / "repository"
            repository.mkdir()
            hooks = parent / "empty-hooks"
            hooks.mkdir()
            self.assertTrue(repository != project and (repository / ".git") != (project / ".git"),
                            "Fixture must have its own isolated Git directory")

            def git(*arguments, expected=0):
                command = ["git", "-C", str(repository), "-c", "core.hooksPath=" + str(hooks),
                           "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *arguments]
                result = subprocess.run(command, env=environment, capture_output=True, check=False)
                self.assertTrue(result.returncode == expected, "Isolated fixture Git operation failed")
                return result.stdout

            git("init", "--initial-branch=main")
            self.assertTrue(Path(git("rev-parse", "--absolute-git-dir").decode().strip()).resolve() == repository / ".git",
                            "Git must target the fixture, never the project")
            (repository / ".gitignore").write_text("target/\nlogs/\n")
            file = repository / "conflict.txt"
            file.write_text("base\n")
            git("add", ".")
            git("commit", "-m", "Fixture base")
            git("checkout", "-b", "side")
            file.write_text("side\n")
            git("commit", "-am", "Side change")
            git("checkout", "main")
            file.write_text("main\n")
            git("commit", "-am", "Main change")
            git("merge", "--no-commit", "side", expected=1)
            self.assertTrue((repository / ".git/MERGE_HEAD").is_file(), "Fixture must have a real conflicted merge")
            canary = synthetic_token()
            file.write_text("resolved\nsynthetic-token=" + canary + "\n")
            git("add", "conflict.txt")
            git("commit", "-m", "Resolve fixture merge")
            merge = git("rev-parse", "HEAD").decode().strip()
            self.assertTrue(canary.encode() in git("show", merge + ":conflict.txt"), "Merge fixture lacks synthetic token")
            for ref in (merge + "^1:conflict.txt", merge + "^2:conflict.txt"):
                self.assertTrue(canary.encode() not in git("show", ref), "Token must be introduced only by merge resolution")
            file.write_text("resolved\n")
            git("commit", "-am", "Remove fixture token")
            self.assertTrue(canary not in file.read_text(), "Current fixture worktree must be clean")

            # Control: the previous command misses the merge-only secret.
            control_report = parent / "control.json"
            control = subprocess.run([binary, "--redact=100", "--no-banner", "--no-color", "--report-format=json",
                                      "--report-path=" + str(control_report), "git", "--log-opts=--all", "."],
                                     cwd=repository, env=environment, capture_output=True, check=False)
            self.assertTrue(control.returncode == 0 and json.loads(control_report.read_text()) == [],
                            "Control must demonstrate the former merge-history gap")
            self.assertTrue(canary.encode() not in control.stdout + control.stderr, "Control output exposed synthetic token")

            trace = parent / "git-trace.log"
            summary = parent / "step-summary.md"
            environment.update({"GIT_TRACE": str(trace), "GITHUB_STEP_SUMMARY": str(summary)})
            output, errors = io.StringIO(), io.StringIO()
            statuses = []
            real_run = checks.run

            def traced_scan(*arguments, **kwargs):
                status = real_run(*arguments, **kwargs)
                statuses.append(status)
                return status

            with patch.object(checks, "ROOT", repository), patch.object(checks, "install", return_value=binary), patch.object(checks, "run", side_effect=traced_scan), patch.dict(os.environ, environment, clear=True), patch.object(sys, "argv", ["checks.py", "secrets"]), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                status = checks.main()
            self.assertEqual(1, status)
            self.assertEqual([1, 0], statuses, "History must detect the secret; current worktree must pass")
            history = json.loads((repository / "target/ci/secrets-history.json").read_text())
            self.assertTrue(any(f.get("Commit") == merge for f in history), "Scanner must attribute detection to the merge")
            self.assertEqual([], json.loads((repository / "target/ci/secrets-worktree.json").read_text()))
            self.assertTrue(any("log -p -U0 --all --full-history --diff-merges=separate" in line
                                for line in trace.read_text().splitlines()), "Gitleaks must actually pass all merge flags to Git")
            private_output = "".join(p.read_text(encoding="utf-8", errors="replace")
                                     for folder in (repository / "logs", repository / "target/ci")
                                     for p in folder.iterdir() if p.is_file())
            self.assertTrue(canary not in private_output + output.getvalue() + errors.getvalue() + summary.read_text(),
                            "Scanner logs, reports, summaries and exceptions must redact the synthetic token")
            self.assertTrue("REDACTED" in json.dumps(history), "History finding must explicitly redact its secret")
        self.assertEqual(before, project_state(), "Fixture must not change the actual project HEAD or refs")


if __name__ == "__main__":
    unittest.main()
