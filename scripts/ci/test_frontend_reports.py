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
    'real HTTPS HTTP2 requests validate Host authority and Origin independently',
    "every route supports direct entry, accessible landmarks, and honest placeholders",
    "navigation, active state, breadcrumbs, and browser history work",
    "mobile dialog traps focus, closes with Escape, and restores focus",
    "resizing an open mobile menu restores focus to desktop navigation",
    "skip link reaches main content and proxy rejects mutations and unsupported routes",
)
NODE_TITLES = {
    'create-case.test.ts': ('creation sends exact fields once with fresh CSRF private Basic and session cookie',
 'creation validates backend field boundaries blank semantics NUL and empty description',
 'creation maps 400 401 403 404 and 409 without exposing server bodies or retrying',
 'creation treats server network unexpected status and malformed success as uncertain without '
 'retry',
 'creation CSRF refresh rejection never sends a POST',
 'creation sign-out aborts pending POST and rejects late headers and bodies',
 'creation account switching rejects stale successes errors bodies and CSRF before POST'),
    'cases-api.test.ts': (
        'case reads use exact GET contracts with private authentication and no caching',
        'empty and capped case arrays preserve server ordering without invented pagination',
        'case 401 clears authentication while 403 and 404 preserve safe denial distinctions',
        'case network server and malformed responses fail safely without retry',
        'case payload validation rejects incomplete mismatched duplicate and over-limit data',
        'sign-out aborts pending case list and detail responses including late bodies',
        'account switching rejects old case successes failures and bodies without clearing the new account',
    ),
    'auth-client.test.ts': (
        'authentication commits only after real-contract identity and CSRF bootstrap',
        'incorrect credentials and 401 clear identity and credentials',
        'generic 5xx and network failures expose fixed safe messages',
        'incomplete CSRF bootstrap and unsupported identity fail closed',
        'local sign-out aborts pending requests and prevents further authenticated calls',
        'late login and old-account 401 cannot restore or clear a new identity',
        'late response bodies and CSRF bootstrap cannot revive a signed-out context',
        'each unsafe request refreshes CSRF with the session cookie and overwrites caller tokens',
        'unsafe failures including ambiguous network loss and 403 are never retried',
        'CSRF refresh failure never sends an unsafe request',
        'new clients require credentials and external or malformed request targets are refused',
        'HTTP transport and Basic delimiter/control injection are refused before sending',
    ),
    'proxy.test.ts': (
        'native Basic challenge suppression is limited to explicit Basic cookie-bearing UI denials',
        'HTTP2 Host and authority must each match the exact local boundary',
        'explicit host and origin checks remain strict on HTTP and HTTPS',
        'only supported read routes pass the foundation proxy policy',
        'unsupported, malformed, and external targets are denied',
    ),
    'process-cleanup.test.ts': (
        'owned frontend shutdown waits for confirmed exit',
        'frontend termination failures fail acceptance without raw diagnostics',
        'frontend shutdown timeout fails acceptance',
        'browser close failure still attempts frontend shutdown',
        'browser close timeout still attempts frontend shutdown',
        'nonzero frontend exits are rejected and already closed children are not signalled',
    ),
}


NODE_TITLES["membership.test.ts"] = ('membership sends exact fields once with fresh CSRF private Basic and session cookie', 'membership validates exact UUID and responsibility before sending', 'membership maps 400 401 403 404 and 409 without exposing server bodies or retrying', 'membership treats server network unexpected status and malformed success as uncertain without retry', 'membership CSRF refresh rejection never sends a POST', 'membership sign-out aborts pending POST and rejects late headers and bodies', 'membership account switching rejects stale successes errors bodies and CSRF before POST')
NODE_TITLES["proxy.test.ts"] += ('membership proxy permits only the exact UUID POST and keeps all other methods denied',)
MEMBERSHIP_TITLES = ('membership keyboard success confirms exact grant with fresh CSRF and mobile accessibility', 'membership invalid UUID and missing responsibility focus accessible errors without POST', 'membership pending CSRF and POST prevent double submission and discard unmounted results', 'membership safely handles validation permission CSRF duplicate missing server network and uncertain results', 'membership failed CSRF bootstrap blocks POST and noninvestigators have no grant form', 'membership sign-out and account switch reject stale POST successes and unauthorized errors')


EVIDENCE_TITLES = ('evidence listing and metadata details support keyboard mobile layout and safe text', 'evidence loading empty results and unavailable identifiers send no unsupported requests', 'evidence cursor pages follow opaque server positions and recheck previous pages', 'evidence HTTP and network denials stay bounded without leaking response details', 'evidence malformed pages and details fail closed without private fields or previews', 'evidence stale route and page responses cannot replace newer case screens', 'evidence sign-out and account switching reject late successes errors and cursors', 'evidence concealed cross-case denials and real proxy boundaries keep byte workflows unavailable')
NODE_TITLES["evidence-api.test.ts"] = ('evidence reads use exact public GET contracts private Basic and no session cookies or bytes', 'evidence pagination reuses opaque case-bound cursors and preserves empty and terminal pages', 'evidence invalid identifiers and cursor injection are refused before requests', 'evidence rejects malformed fields unsafe integers private properties and invalid page contracts', 'evidence errors and unexpected statuses expose bounded feedback without retry', 'evidence sign-out aborts pending list detail headers and bodies', 'evidence account switching rejects stale successes unauthorized errors bodies and continuation cursors')
NODE_TITLES["proxy.test.ts"] += ('evidence proxy allows only metadata GETs and bounded canonical pagination without challenge suppression',)

UPLOAD_TITLES = ('upload keyboard success sends raw synthetic bytes and shows only validated ingestion receipt', 'upload invalid files and identifiers fail locally with keyboard and mobile feedback', 'upload pending CSRF and POST prevent duplicate submission and preserve retry key', 'upload denied conflict size server malformed and unexpected outcomes never fabricate success', 'upload navigation logout and account changes discard late success and denial', 'upload roles CSRF and real proxy boundaries deny unsupported mutations')
NODE_TITLES["upload.test.ts"] = ('upload raw body exact headers fresh CSRF and manual replay preserve one key and validated 201', 'upload validates byte boundaries filenames identifiers and role without reading file bytes', 'upload rejects unexpected successful statuses and malformed or mismatched receipts', 'upload denials conflicts size and ambiguous failures never retry or expose diagnostics', 'upload failed CSRF bootstrap sends no evidence body', 'upload logout and account switching reject pending headers bodies and old unauthorized responses', 'upload attempt cannot cross authentication snapshots even for the same username')
NODE_TITLES["proxy.test.ts"] += ('upload proxy allows only exact UUID POST and narrowly suppresses its Basic 401',)

DOWNLOAD_TITLES = ('download keyboard browser handoff preserves bytes headers accessibility and cleans URLs', 'download pending duplicate clicks and scope changes never hand off stale bytes', 'download failures malformed responses and timeout never fabricate browser handoff', 'download handoff failure cleans URL and role restrictions preserve proxy boundaries')
NODE_TITLES["download.test.ts"] = ('download exact authenticated GET omits cookies CSRF body redirects and preserves binary bytes', 'download filenames match backend projection and reject injection with portable fallback', 'download rejects statuses malformed headers truncation overflow and unsafe targets without retry', 'download size ceiling accepts 16 MiB and cancels a stream before excess buffering', 'download pending bodies cancel on timeout caller abort logout and account switch', 'download stale headers cannot clear another account and network errors stay bounded', 'download concurrent requests have independent abort and body state')
NODE_TITLES["proxy.test.ts"] += ('download proxy permits only canonical UUID GET without suppressing authentication challenges',)

VERIFICATION_TITLES = ('verification keyboard all outcomes refresh CSRF use empty authenticated POST and accessible observations', 'verification malformed schema headers statuses and network failure never claim confirmed integrity or retry', 'verification cancelled or failed CSRF never posts and duplicate clicks remain single operations', 'verification late headers and 401 cannot affect new routes logout or distinct account UUIDs', 'verification body cancellation timeout and independent download never expose stale observations', 'verification role gates and real proxy deny GET query slash and unsupported methods')
NODE_TITLES["verify.test.ts"] = ('verification exact empty POST uses explicit Basic fresh session CSRF and all five outcomes', 'verification strict schema headers statuses and byte bounds fail without diagnostics or retry', 'verification failed invalid and cancelled CSRF never dispatches POST', 'verification stale headers and 401 cannot clear distinct accounts or a new route', 'verification bounded JSON consumption cancels through EOF timeout logout and account changes', 'verification network loss overflow and independent concurrent operations never retry', 'verification invalid identifiers and ineligible roles do not dispatch any operation')
NODE_TITLES["verify.test.ts"] += ('verification header timeouts and CSRF network failure stop without automatic retry',)
NODE_TITLES["proxy.test.ts"] += ('verification proxy allows only canonical POST and cookie-bearing Basic 401 suppression',)


CUSTODY_TITLES = (
    'custody keyboard request and cancellation preserve authoritative history and accessibility',
    'custody recipient acceptance rejection and explicit expiration use original request facts',
    'custody bounded history pagination and latest tail never fetch every page',
    'custody changing versions and invalid history disable mutations without polling',
    'custody ambiguous acknowledgements retry exact commands even after refresh failure',
    'custody roles validation denials malformed success and CSRF fail without transitions',
    'custody account navigation late 401 duplicate clicks and body timeout remain isolated',
    'custody real HTTPS proxy rejects unsupported methods queries encodings and authority',
)
NODE_TITLES['custody.test.ts'] = (
    'custody history strict mixed schema UUID null action timestamp and sequence validation',
    'custody transfer strict schema retains original request facts and validates bounds',
    'custody history permits actual 100 event maximum above 4 KiB within scoped 512 KiB bound',
    'custody history rejects oversized truncated encoded malformed and unscoped JSON',
    'custody latest tail uses at most two reads and changing versions disable commands',
    'custody mutation bodies use fresh CSRF and original receipt facts for every outcome',
    'custody request replay accepts terminal receipts without inventing current custody',
    'custody lost acknowledgement retries exact immutable command with a fresh token',
    'custody shared synchronous mutation lock prevents competing and duplicate submissions',
    'custody role and observed actor controls never substitute for backend authorization',
    'custody rejected and malformed acknowledgements expose no diagnostics and never retry',
    'custody stale headers and late 401 cannot affect navigation or a different account',
    'custody CSRF failure and scope changes prevent POST dispatch',
    'custody bounded history body cancellation rejects stale EOF and clears readers',
    'custody timeout is uncertain and command and CSRF bounds remain 4 KiB',
)
NODE_TITLES['proxy.test.ts'] += ('custody proxy permits exact history and commands with narrowly scoped challenge suppression',)
NODE_TITLES['auth-monitor.test.ts'] = (
    'page-cancelled interception is counted without failing the monitor',
    'any other continue error fails the monitor, including near-miss messages',
    'native challenges are counted, cancelled and fail the monitor',
    'challenge cancellation errors stay strict even with the tolerated message',
    'paused hook runs before continuing and its failure fails the monitor',
)


def node_report(prefix='/fixture/frontend/tests/'):
    root = ET.Element('testsuites')
    for file, titles in NODE_TITLES.items():
        for title in titles:
            ET.SubElement(root, 'testcase', {'name': title, 'file': prefix + file,
                                          'classname': 'test', 'time': '0.001'})
    return root


GOOD_XML = ET.tostring(node_report(), encoding='unicode')
AUTHENTICATION_TITLES = (
    "protected routes and refresh require explicit credentials without persistence",
    "keyboard login and safe failure feedback are accessible",
    "server and network failures do not reveal response details",
    "local sign-out clears identity and prevents back navigation from exposing protected screens",
    "CSRF bootstrap gates protected screens and cancelled sign-in rejects late identity",
)
INVALID = (ValueError, KeyError, TypeError, OSError)
CASE_TITLES = (
    'case listing and details support keyboard navigation mobile layout and accessible fields',
    'case loading empty results and the nonpaginated 100-case limit are explicit',
    'case list and details handle 401 403 404 server and network failures safely',
    'case retry rechecks server access and malformed identifiers never send a request',
    'late case detail responses cannot replace a newer route or revive an unmounted list',
    'sign-out during pending case reads clears all case state and rejects late responses',
    'account switching during case requests and after loaded data prevents cross-account leakage',
)


CREATION_TITLES = ('creation keyboard success navigates to confirmed details and refreshes discovery accessibly on '
 'mobile',
 'creation missing invalid and long fields have accessible feedback without extra business rules',
 'creation pending submission prevents duplicates and unmounted responses cannot navigate',
 'creation handles permission CSRF validation conflict server network and malformed outcomes '
 'without retry',
 'creation CSRF refresh failure blocks POST and noninvestigators cannot use the form',
 'creation sign-out and account switch reject late POST success and unauthorized responses')


def valid_report():
    report = {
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
        "stats": {"expected": 124, "skipped": 0, "unexpected": 0, "flaky": 0},
        "errors": [],
    }
    authentication = {'title': 'authentication.spec.ts', 'file': 'authentication.spec.ts', 'specs': []}
    for title in AUTHENTICATION_TITLES:
        spec = copy.deepcopy(report['suites'][0]['specs'][0])
        spec['file'] = 'authentication.spec.ts'
        spec['title'] = title
        authentication['specs'].append(spec)
    report["suites"].append(authentication)
    report['suites'].append({
        'title': 'cases.spec.ts', 'file': 'cases.spec.ts',
        'specs': [{
            'title': title, 'file': 'cases.spec.ts', 'ok': True,
            'tests': [{
                'projectId': name, 'projectName': name,
                'expectedStatus': 'passed', 'status': 'expected',
                'results': [{'status': 'passed', 'retry': 0, 'errors': []}],
            } for name in ('desktop', 'mobile')],
        } for title in CASE_TITLES],
    })
    creation = copy.deepcopy(report['suites'][-1])
    creation.update(title='create-case.spec.ts', file='create-case.spec.ts')
    creation['specs'] = []
    for title in CREATION_TITLES:
        spec = copy.deepcopy(report['suites'][-1]['specs'][0])
        spec.update(title=title, file='create-case.spec.ts')
        creation['specs'].append(spec)
    report['suites'].append(creation)
    membership = copy.deepcopy(report['suites'][-1])
    membership.update(title='membership.spec.ts', file='membership.spec.ts')
    membership['specs'] = []
    for title in MEMBERSHIP_TITLES:
        spec = copy.deepcopy(report['suites'][-1]['specs'][0])
        spec.update(title=title, file='membership.spec.ts')
        membership['specs'].append(spec)
    report['suites'].append(membership)
    evidence = copy.deepcopy(report['suites'][-1])
    evidence.update(title='evidence.spec.ts', file='evidence.spec.ts')
    evidence['specs'] = []
    for title in EVIDENCE_TITLES:
        spec = copy.deepcopy(report['suites'][-1]['specs'][0])
        spec.update(title=title, file='evidence.spec.ts')
        evidence['specs'].append(spec)
    report['suites'].append(evidence)
    upload = copy.deepcopy(evidence)
    upload.update(title='upload.spec.ts', file='upload.spec.ts')
    upload['specs'] = []
    for title in UPLOAD_TITLES:
        spec = copy.deepcopy(evidence['specs'][0])
        spec.update(title=title, file='upload.spec.ts')
        upload['specs'].append(spec)
    report['suites'].append(upload)
    download = copy.deepcopy(upload)
    download.update(title='download.spec.ts', file='download.spec.ts')
    download['specs'] = []
    for title in DOWNLOAD_TITLES:
        spec = copy.deepcopy(upload['specs'][0])
        spec.update(title=title, file='download.spec.ts')
        download['specs'].append(spec)
    report['suites'].append(download)
    verification = copy.deepcopy(download)
    verification.update(title='verify.spec.ts', file='verify.spec.ts')
    verification['specs'] = []
    for title in VERIFICATION_TITLES:
        spec = copy.deepcopy(download['specs'][0])
        spec.update(title=title, file='verify.spec.ts')
        verification['specs'].append(spec)
    report['suites'].append(verification)
    custody = copy.deepcopy(verification)
    custody.update(title='custody.spec.ts', file='custody.spec.ts')
    custody['specs'] = []
    for title in CUSTODY_TITLES:
        spec = copy.deepcopy(verification['specs'][0])
        spec.update(title=title, file='custody.spec.ts')
        custody['specs'].append(spec)
    report['suites'].append(custody)
    return report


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

    def test_every_custody_browser_identity_rejects_missing_duplicate_skip_and_retry(self):
        for index in range(len(CUSTODY_TITLES)):
            for project in range(2):
                for variant in ('missing', 'duplicate', 'skipped', 'retry'):
                    self.report = valid_report()
                    spec = next(s for s in self.report['suites'] if s['file'] == 'custody.spec.ts')['specs'][index]
                    if variant == 'missing':
                        del spec['tests'][project]
                    elif variant == 'duplicate':
                        spec['tests'].append(copy.deepcopy(spec['tests'][project]))
                    elif variant == 'retry':
                        spec['tests'][project]['results'][0]['retry'] = 1
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_custody_node_identity_rejects_missing_duplicate_and_skip(self):
        identities = [('custody.test.ts', title) for title in NODE_TITLES['custody.test.ts']]
        identities.append(('proxy.test.ts', 'custody proxy permits exact history and commands with narrowly scoped challenge suppression'))
        for file, title in identities:
            for variant in ('missing', 'duplicate', 'skipped'):
                root = node_report()
                case = next(c for c in root if c.get('name') == title and c.get('file', '').endswith('/' + file))
                if variant == 'missing':
                    root.remove(case)
                elif variant == 'duplicate':
                    root.append(copy.deepcopy(case))
                else:
                    ET.SubElement(case, 'skipped')
                self.reject_node(root)

    def test_every_verification_browser_identity_rejects_missing_duplicate_and_skipped(self):
        for index in range(len(VERIFICATION_TITLES)):
            for project in range(2):
                for variant in ('missing', 'duplicate', 'skipped'):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'verify.spec.ts')['specs'][index]
                    if variant == 'missing':
                        del spec['tests'][project]
                    elif variant == 'duplicate':
                        spec['tests'].append(copy.deepcopy(spec['tests'][project]))
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_verification_node_identity_rejects_missing_duplicate_and_skipped(self):
        for title in (*NODE_TITLES['verify.test.ts'], 'verification proxy allows only canonical POST and cookie-bearing Basic 401 suppression'):
            for variant in ('missing', 'duplicate', 'skipped'):
                root = node_report()
                case = next(case for case in root if case.attrib['name'] == title)
                if variant == 'missing':
                    root.remove(case)
                elif variant == 'duplicate':
                    root.append(copy.deepcopy(case))
                else:
                    ET.SubElement(case, 'skipped')
                self.reject_node(root)

    def test_every_download_browser_identity_is_required_and_cannot_be_skipped(self):
        for index in range(len(DOWNLOAD_TITLES)):
            for project in range(2):
                for missing in (True, False):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'download.spec.ts')['specs'][index]
                    if missing:
                        del spec['tests'][project]
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_download_node_identity_is_required_and_cannot_be_skipped(self):
        for title in NODE_TITLES['download.test.ts']:
            for missing in (True, False):
                root = node_report()
                case = next(case for case in root if case.attrib['name'] == title)
                if missing:
                    root.remove(case)
                else:
                    ET.SubElement(case, 'skipped')
                self.reject_node(root)

    def test_every_upload_browser_identity_is_required_and_cannot_be_skipped(self):
        for index in range(len(UPLOAD_TITLES)):
            for project in range(2):
                for missing in (True, False):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'upload.spec.ts')['specs'][index]
                    if missing:
                        del spec['tests'][project]
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_upload_node_identity_is_required_and_cannot_be_skipped(self):
        for title in NODE_TITLES['upload.test.ts']:
            for missing in (True, False):
                root = node_report()
                case = next(case for case in root if case.attrib['name'] == title)
                if missing:
                    root.remove(case)
                else:
                    ET.SubElement(case, 'skipped')
                self.reject_node(root)

    def test_every_evidence_browser_identity_is_required_and_cannot_be_skipped(self):
        for index in range(len(EVIDENCE_TITLES)):
            for project in range(2):
                for missing in (True, False):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'evidence.spec.ts')['specs'][index]
                    if missing:
                        del spec['tests'][project]
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_evidence_node_identity_is_required_and_cannot_be_skipped(self):
        for title in NODE_TITLES['evidence-api.test.ts']:
            for missing in (True, False):
                root = node_report()
                case = next(case for case in root if case.attrib['name'] == title)
                if missing:
                    root.remove(case)
                else:
                    ET.SubElement(case, 'skipped')
                self.reject_node(root)

    def test_every_membership_identity_is_required_and_cannot_be_skipped(self):
        for index in range(len(MEMBERSHIP_TITLES)):
            for project in range(2):
                for missing in (True, False):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'membership.spec.ts')['specs'][index]
                    if missing:
                        del spec['tests'][project]
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_creation_browser_identity_is_required_and_cannot_be_skipped(self):
        for index in range(len(CREATION_TITLES)):
            for project in range(2):
                for missing in (True, False):
                    self.report = valid_report()
                    spec = next(suite for suite in self.report['suites'] if suite['file'] == 'create-case.spec.ts')['specs'][index]
                    if missing:
                        del spec['tests'][project]
                    else:
                        spec['tests'][project]['results'][0]['status'] = 'skipped'
                    self.reject()

    def test_every_creation_node_identity_is_required_and_cannot_be_skipped(self):
        for title in NODE_TITLES['create-case.test.ts']:
            for missing in (True, False):
                root = node_report()
                case = next(case for case in root if case.attrib['name'] == title)
                if missing:
                    root.remove(case)
                else:
                    ET.SubElement(case, 'skipped')
                self.proxy.write_text(ET.tostring(root, encoding='unicode'), encoding='utf-8')
                self.reject()

    def test_complete_report_passes(self):
        self.write_report()
        check_reports(self.root)

    def test_authentication_suite_and_each_project_are_required(self):
        self.report["suites"].pop(1)
        self.reject()
        for index in range(len(AUTHENTICATION_TITLES)):
            for project in (0, 1):
                self.report = valid_report()
                self.report["suites"][1]["specs"][index]["tests"].pop(project)
                self.reject()

    def test_case_suite_and_each_project_are_required(self):
        self.report['suites'].pop(2)
        self.reject()
        for index in range(len(CASE_TITLES)):
            for project in (0, 1):
                self.report = valid_report()
                self.report['suites'][2]['specs'][index]['tests'].pop(project)
                self.reject()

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
        for field, value in (("expected", 35), ("expected", 37), ("skipped", 1),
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
                    '<testsuite>' + '<testcase/>' * 14 + '</testsuite>',
                    '<testsuites>' + '<testcase name="unrelated-duplicate"/>' * 21 + '</testsuites>'):
            with self.subTest(xml=xml):
                self.proxy.write_text(xml, encoding="utf-8")
                with self.assertRaises((ValueError, ET.ParseError)):
                    check_reports(self.root)
        self.proxy.unlink()
        with self.assertRaises(OSError):
            check_reports(self.root)

    def reject_node(self, root):
        self.write_report()
        self.proxy.write_text(ET.tostring(root, encoding='unicode'), encoding='utf-8')
        with self.assertRaises(INVALID):
            check_reports(self.root)

    def test_node_paths_support_windows_and_ubuntu(self):
        self.write_report()
        for prefix in ('C:\\fixture\\frontend\\tests\\', '/home/runner/work/vault/frontend/tests/', 'tests/'):
            self.proxy.write_text(ET.tostring(node_report(prefix), encoding='unicode'), encoding='utf-8')
            check_reports(self.root)

    def test_each_node_identity_is_required_once(self):
        count = sum(len(titles) for titles in NODE_TITLES.values())
        for index in range(count):
            with self.subTest(index=index):
                root = node_report()
                root.remove(root[index])
                self.reject_node(root)
                root = node_report()
                root[index] = copy.deepcopy(root[(index + 1) % count])
                self.reject_node(root)
                root = node_report()
                root.append(copy.deepcopy(root[index]))
                self.reject_node(root)
                root = node_report()
                root[index].set('name', 'unrelated replacement')
                self.reject_node(root)

    def test_node_skips_failures_errors_and_unknown_results_are_rejected(self):
        for tag in ('skipped', 'failure', 'error', 'system-out'):
            root = node_report()
            ET.SubElement(root[0], tag)
            self.reject_node(root)
        root = node_report()
        ET.SubElement(root, 'error')
        self.reject_node(root)
        root = node_report()
        root.set('failures', '1')
        self.reject_node(root)
        root = node_report()
        root[0].text = 'skipped'
        self.reject_node(root)

    def test_incomplete_or_misattributed_node_results_are_rejected(self):
        for attribute in ('name', 'file', 'classname', 'time'):
            root = node_report()
            del root[0].attrib[attribute]
            self.reject_node(root)
        for file in ('other.test.ts', '/fixture/not-tests/auth-client.test.ts', '/fixture/tests/other.test.ts'):
            root = node_report()
            root[0].set('file', file)
            self.reject_node(root)
        for duration in ('', 'NaN', 'Infinity', '-1', 'invalid'):
            root = node_report()
            root[0].set('time', duration)
            self.reject_node(root)
        for key, value in (('status', 'skipped'), ('result', 'failed'), ('classname', 'other')):
            root = node_report()
            root[0].set(key, value)
            self.reject_node(root)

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
