import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET

from frontend_reports import check_reports


# Synthetic fixture with the fields emitted by the installed Playwright JSON
# reporter. No browser URLs, payloads, paths to user data, or raw reports retained.
TITLES = (
    "every route supports direct entry, accessible landmarks, and honest placeholders",
    "navigation, active state, breadcrumbs, and browser history work",
    "mobile dialog traps focus, closes with Escape, and restores focus",
    "resizing an open mobile menu restores focus to desktop navigation",
    "skip link reaches main content and proxy rejects mutations and unsupported routes",
)
GOOD_XML = '<testsuite><testcase name="one"/><testcase name="two"/></testsuite>'
INVALID = (ValueError, KeyError, TypeError, OSError)


def valid_report():
    return {
        "config": {
            "forbidOnly": True, "shard": None,
            "projects": [{"id": name, "name": name, "repeatEach": 1, "retries": 0}
                         for name in ("desktop", "mobile")],
        },
        "suites": [{
            "title": "foundation.spec.ts", "file": "foundation.spec.ts",
            "specs": [{
                "title": title, "file": "foundation.spec.ts", "ok": True,
                "tests": [{
                    "projectId": name, "projectName": name,
                    "expectedStatus": "passed", "status": "expected",
                    "results": [{"status": "passed", "retry": 0, "errors": []}],
                } for name in ("desktop", "mobile")],
            } for title in TITLES],
        }],
        "stats": {"expected": 10, "skipped": 0, "unexpected": 0, "flaky": 0},
        "errors": [],
    }


class FrontendReportsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        (self.root / "test-results").mkdir()
        self.proxy = self.root / "proxy-results.xml"
        self.browser = self.root / "test-results/browser.json"
        self.proxy.write_text(GOOD_XML, encoding="utf-8")
        self.report = valid_report()

    def write_report(self):
        self.browser.write_text(json.dumps(self.report), encoding="utf-8")

    def reject(self):
        self.write_report()
        with self.assertRaises(INVALID):
            check_reports(self.root)

    def first_test(self):
        return self.report["suites"][0]["specs"][0]["tests"][0]

    def test_complete_report_passes(self):
        self.write_report()
        check_reports(self.root)

    def test_required_desktop_test_missing_despite_passing_stats(self):
        self.report["suites"][0]["specs"][0]["tests"].pop(0)
        self.reject()

    def test_required_mobile_test_missing_despite_passing_stats(self):
        self.report["suites"][0]["specs"][0]["tests"].pop(1)
        self.reject()

    def test_project_absent(self):
        for name in ("desktop", "mobile"):
            with self.subTest(project=name):
                self.report = valid_report()
                self.report["config"]["projects"] = [p for p in self.report["config"]["projects"]
                                                       if p["name"] != name]
                self.reject()

    def test_project_has_no_results(self):
        for spec in self.report["suites"][0]["specs"]:
            spec["tests"].pop()
        self.reject()

    def test_duplicate_identity_cannot_replace_missing_test(self):
        specs = self.report["suites"][0]["specs"]
        specs[1] = copy.deepcopy(specs[0])
        self.reject()

    def test_extra_duplicate_identity(self):
        specs = self.report["suites"][0]["specs"]
        specs.append(copy.deepcopy(specs[0]))
        self.reject()

    def test_unknown_file_title_describe_and_project(self):
        for field, value in (("file", "other.spec.ts"), ("title", "unreviewed test")):
            with self.subTest(field=field):
                self.report = valid_report()
                self.report["suites"][0]["specs"][0][field] = value
                self.reject()
        self.report = valid_report()
        suite = self.report["suites"][0]
        suite["suites"] = [{"title": "different describe", "file": suite["file"],
                            "specs": suite["specs"]}]
        suite["specs"] = []
        self.reject()
        self.report = valid_report()
        self.first_test()["projectName"] = "other"
        self.reject()

    def test_skipped_failed_interrupted_timed_out_or_flaky(self):
        for status in ("skipped", "failed", "interrupted", "timedOut"):
            with self.subTest(status=status):
                self.report = valid_report()
                self.first_test()["results"][0]["status"] = status
                self.reject()
        for field, value in (("expectedStatus", "skipped"), ("expectedStatus", "failed"),
                             ("status", "flaky"), ("status", "unexpected")):
            with self.subTest(field=field, value=value):
                self.report = valid_report()
                self.first_test()[field] = value
                self.reject()

    def test_result_errors_retries_or_no_execution(self):
        for results in ([], [{"status": "passed", "retry": 1, "errors": []}],
                        [{"status": "passed", "retry": 0, "errors": ["private"]}],
                        [{"status": "passed", "retry": 0, "errors": [], "error": {}}]):
            with self.subTest(results=results):
                self.report = valid_report()
                self.first_test()["results"] = results
                self.reject()
        self.report = valid_report()
        self.first_test()["results"] *= 2
        self.reject()

    def test_focused_sharded_repeated_or_retried_run(self):
        for field, value in (("forbidOnly", False), ("shard", {"current": 1, "total": 2})):
            with self.subTest(field=field):
                self.report = valid_report()
                self.report["config"][field] = value
                self.reject()
        for field, value in (("repeatEach", 2), ("retries", 1), ("id", "other")):
            with self.subTest(field=field):
                self.report = valid_report()
                self.report["config"]["projects"][0][field] = value
                self.reject()
        self.report = valid_report()
        self.report["errors"] = [{"message": "focused run error"}]
        self.reject()

    def test_failed_spec_or_inconsistent_stats(self):
        self.report["suites"][0]["specs"][0]["ok"] = False
        self.reject()
        for field, value in (("expected", 9), ("expected", 11), ("skipped", 1),
                             ("unexpected", 1), ("flaky", 1)):
            with self.subTest(field=field, value=value):
                self.report = valid_report()
                self.report["stats"][field] = value
                self.reject()

    def test_missing_or_malformed_json(self):
        with self.assertRaises(OSError):
            check_reports(self.root)
        for text in ('{', '', 'null', '[]', '{"stats":{"expected":10}}'):
            with self.subTest(text=text):
                self.browser.write_text(text, encoding="utf-8")
                with self.assertRaises(INVALID):
                    check_reports(self.root)

    def test_incomplete_report_fields(self):
        paths = [(key,) for key in ("config", "suites", "errors", "stats")]
        paths += [("config", key) for key in ("projects", "forbidOnly", "shard")]
        paths += [("suites", 0, "specs", 0, key) for key in ("title", "file", "ok", "tests")]
        paths += [("suites", 0, "specs", 0, "tests", 0, key)
                  for key in ("projectId", "projectName", "expectedStatus", "status", "results")]
        paths += [("suites", 0, "specs", 0, "tests", 0, "results", 0, key)
                  for key in ("status", "retry", "errors")]
        for path in paths:
            with self.subTest(path=path):
                self.report = valid_report()
                node = self.report
                for key in path[:-1]:
                    node = node[key]
                del node[path[-1]]
                self.reject()

    def test_proxy_gate_remains_fail_closed(self):
        self.write_report()
        for xml in ('<testsuite/>', '<testsuite>',
                    '<testsuite><testcase/><testcase><skipped/></testcase></testsuite>',
                    '<testsuite><testcase/><testcase><failure/></testcase></testsuite>',
                    '<testsuite><testcase/><testcase><error/></testcase></testsuite>'):
            with self.subTest(xml=xml):
                self.proxy.write_text(xml, encoding="utf-8")
                with self.assertRaises((ValueError, ET.ParseError)):
                    check_reports(self.root)
        self.proxy.unlink()
        with self.assertRaises(OSError):
            check_reports(self.root)

    def test_cli_output_is_sanitized(self):
        script = Path(__file__).with_name("frontend_reports.py").resolve()
        for text in ('{"private-report-marker":', json.dumps({**valid_report(), "errors": ["private-report-marker"]})):
            with self.subTest(text=text):
                self.browser.write_text(text, encoding="utf-8")
                result = subprocess.run([sys.executable, str(script)], cwd=self.root,
                                        capture_output=True, text=True, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertEqual(result.stderr.strip(),
                                 "Frontend report gate failed: missing, invalid, failed or skipped tests")
        self.write_report()
        result = subprocess.run([sys.executable, str(script)], cwd=self.root,
                                capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.strip(),
                         "Frontend report gate passed: proxy and browser tests completed without skips")
