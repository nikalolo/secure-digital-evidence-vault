"""Fail closed on missing, skipped or incomplete frontend tests; print no report data."""
import json
import math
from pathlib import Path
import xml.etree.ElementTree as ET


# Explicit coverage contract: file, describe path, test title, project.
# Update only alongside a reviewed change to the browser suite/configuration.
REQUIRED_PROJECTS = frozenset({"desktop", "mobile"})
EXPECTED_TITLES = (
    'real HTTPS HTTP2 requests validate Host authority and Origin independently',
    "every route supports direct entry, accessible landmarks, and honest placeholders",
    "navigation, active state, breadcrumbs, and browser history work",
    "mobile dialog traps focus, closes with Escape, and restores focus",
    "resizing an open mobile menu restores focus to desktop navigation",
    "skip link reaches main content and proxy rejects mutations and unsupported routes",
)
EXPECTED_TESTS = frozenset(
    ("foundation.spec.ts", (), title, project)
    for title in EXPECTED_TITLES for project in REQUIRED_PROJECTS
)
AUTHENTICATION_TITLES = (
    "protected routes and refresh require explicit credentials without persistence",
    "keyboard login and safe failure feedback are accessible",
    "server and network failures do not reveal response details",
    "local sign-out clears identity and prevents back navigation from exposing protected screens",
    "CSRF bootstrap gates protected screens and cancelled sign-in rejects late identity",
)
EXPECTED_TESTS |= frozenset(
    ("authentication.spec.ts", (), title, project)
    for title in AUTHENTICATION_TITLES for project in REQUIRED_PROJECTS
)
CASE_TITLES = (
    'case listing and details support keyboard navigation mobile layout and accessible fields',
    'case loading empty results and the nonpaginated 100-case limit are explicit',
    'case list and details handle 401 403 404 server and network failures safely',
    'case retry rechecks server access and malformed identifiers never send a request',
    'late case detail responses cannot replace a newer route or revive an unmounted list',
    'sign-out during pending case reads clears all case state and rejects late responses',
    'account switching during case requests and after loaded data prevents cross-account leakage',
)
EXPECTED_TESTS |= frozenset(
    ('cases.spec.ts', (), title, project)
    for title in CASE_TITLES for project in REQUIRED_PROJECTS
)

CREATION_TITLES = ('creation keyboard success navigates to confirmed details and refreshes discovery accessibly on '
 'mobile',
 'creation missing invalid and long fields have accessible feedback without extra business rules',
 'creation pending submission prevents duplicates and unmounted responses cannot navigate',
 'creation handles permission CSRF validation conflict server network and malformed outcomes '
 'without retry',
 'creation CSRF refresh failure blocks POST and noninvestigators cannot use the form',
 'creation sign-out and account switch reject late POST success and unauthorized responses')
EXPECTED_TESTS |= frozenset(("create-case.spec.ts", (), title, project) for title in CREATION_TITLES for project in REQUIRED_PROJECTS)

# Node 24's JUnit reporter emits flat <testcase name/classname/file/time/>
# entries inside <testsuites>; passed cases have no child result elements.
EXPECTED_NODE_TESTS = frozenset({
    ('auth-client.test.ts', title) for title in (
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
    )
} | {
    ('proxy.test.ts', title) for title in (
        'native Basic challenge suppression is limited to explicit Basic cookie-bearing UI denials',
        'HTTP2 Host and authority must each match the exact local boundary',
        'explicit host and origin checks remain strict on HTTP and HTTPS',
        'only supported read routes pass the foundation proxy policy',
        'unsupported, malformed, and external targets are denied',
    )
} | {
    ('process-cleanup.test.ts', title) for title in (
        'owned frontend shutdown waits for confirmed exit',
        'frontend termination failures fail acceptance without raw diagnostics',
        'frontend shutdown timeout fails acceptance',
        'browser close failure still attempts frontend shutdown',
        'browser close timeout still attempts frontend shutdown',
        'nonzero frontend exits are rejected and already closed children are not signalled',
    )
} | {
    ('cases-api.test.ts', title) for title in (
        'case reads use exact GET contracts with private authentication and no caching',
        'empty and capped case arrays preserve server ordering without invented pagination',
        'case 401 clears authentication while 403 and 404 preserve safe denial distinctions',
        'case network server and malformed responses fail safely without retry',
        'case payload validation rejects incomplete mismatched duplicate and over-limit data',
        'sign-out aborts pending case list and detail responses including late bodies',
        'account switching rejects old case successes failures and bodies without clearing the new account',
    )
})

EXPECTED_NODE_TESTS |= frozenset(("create-case.test.ts", title) for title in ('creation sends exact fields once with fresh CSRF private Basic and session cookie',
 'creation validates backend field boundaries blank semantics NUL and empty description',
 'creation maps 400 401 403 404 and 409 without exposing server bodies or retrying',
 'creation treats server network unexpected status and malformed success as uncertain without '
 'retry',
 'creation CSRF refresh rejection never sends a POST',
 'creation sign-out aborts pending POST and rejects late headers and bodies',
 'creation account switching rejects stale successes errors bodies and CSRF before POST'))


MEMBERSHIP_TITLES = ('membership keyboard success confirms exact grant with fresh CSRF and mobile accessibility', 'membership invalid UUID and missing responsibility focus accessible errors without POST', 'membership pending CSRF and POST prevent double submission and discard unmounted results', 'membership safely handles validation permission CSRF duplicate missing server network and uncertain results', 'membership failed CSRF bootstrap blocks POST and noninvestigators have no grant form', 'membership sign-out and account switch reject stale POST successes and unauthorized errors')
EXPECTED_TESTS |= frozenset(("membership.spec.ts", (), title, project) for title in MEMBERSHIP_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(("membership.test.ts", title) for title in ('membership sends exact fields once with fresh CSRF private Basic and session cookie', 'membership validates exact UUID and responsibility before sending', 'membership maps 400 401 403 404 and 409 without exposing server bodies or retrying', 'membership treats server network unexpected status and malformed success as uncertain without retry', 'membership CSRF refresh rejection never sends a POST', 'membership sign-out aborts pending POST and rejects late headers and bodies', 'membership account switching rejects stale successes errors bodies and CSRF before POST'))
EXPECTED_NODE_TESTS |= frozenset({("proxy.test.ts", 'membership proxy permits only the exact UUID POST and keeps all other methods denied')})


EVIDENCE_TITLES = ('evidence listing and metadata details support keyboard mobile layout and safe text', 'evidence loading empty results and unavailable identifiers send no unsupported requests', 'evidence cursor pages follow opaque server positions and recheck previous pages', 'evidence HTTP and network denials stay bounded without leaking response details', 'evidence malformed pages and details fail closed without private fields or previews', 'evidence stale route and page responses cannot replace newer case screens', 'evidence sign-out and account switching reject late successes errors and cursors', 'evidence concealed cross-case denials and real proxy boundaries keep byte workflows unavailable')
EXPECTED_TESTS |= frozenset(("evidence.spec.ts", (), title, project) for title in EVIDENCE_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(("evidence-api.test.ts", title) for title in ('evidence reads use exact public GET contracts private Basic and no session cookies or bytes', 'evidence pagination reuses opaque case-bound cursors and preserves empty and terminal pages', 'evidence invalid identifiers and cursor injection are refused before requests', 'evidence rejects malformed fields unsafe integers private properties and invalid page contracts', 'evidence errors and unexpected statuses expose bounded feedback without retry', 'evidence sign-out aborts pending list detail headers and bodies', 'evidence account switching rejects stale successes unauthorized errors bodies and continuation cursors'))
EXPECTED_NODE_TESTS |= frozenset({("proxy.test.ts", 'evidence proxy allows only metadata GETs and bounded canonical pagination without challenge suppression')})


UPLOAD_TITLES = ('upload keyboard success sends raw synthetic bytes and shows only validated ingestion receipt', 'upload invalid files and identifiers fail locally with keyboard and mobile feedback', 'upload pending CSRF and POST prevent duplicate submission and preserve retry key', 'upload denied conflict size server malformed and unexpected outcomes never fabricate success', 'upload navigation logout and account changes discard late success and denial', 'upload roles CSRF and real proxy boundaries deny unsupported mutations')
EXPECTED_TESTS |= frozenset(("upload.spec.ts", (), title, project) for title in UPLOAD_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(("upload.test.ts", title) for title in ('upload raw body exact headers fresh CSRF and manual replay preserve one key and validated 201', 'upload validates byte boundaries filenames identifiers and role without reading file bytes', 'upload rejects unexpected successful statuses and malformed or mismatched receipts', 'upload denials conflicts size and ambiguous failures never retry or expose diagnostics', 'upload failed CSRF bootstrap sends no evidence body', 'upload logout and account switching reject pending headers bodies and old unauthorized responses', 'upload attempt cannot cross authentication snapshots even for the same username'))
EXPECTED_NODE_TESTS |= frozenset({("proxy.test.ts", 'upload proxy allows only exact UUID POST and narrowly suppresses its Basic 401')})


DOWNLOAD_TITLES = ('download keyboard browser handoff preserves bytes headers accessibility and cleans URLs', 'download pending duplicate clicks and scope changes never hand off stale bytes', 'download failures malformed responses and timeout never fabricate browser handoff', 'download handoff failure cleans URL and role restrictions preserve proxy boundaries')
EXPECTED_TESTS |= frozenset(("download.spec.ts", (), title, project) for title in DOWNLOAD_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(("download.test.ts", title) for title in ('download exact authenticated GET omits cookies CSRF body redirects and preserves binary bytes', 'download filenames match backend projection and reject injection with portable fallback', 'download rejects statuses malformed headers truncation overflow and unsafe targets without retry', 'download size ceiling accepts 16 MiB and cancels a stream before excess buffering', 'download pending bodies cancel on timeout caller abort logout and account switch', 'download stale headers cannot clear another account and network errors stay bounded', 'download concurrent requests have independent abort and body state'))
EXPECTED_NODE_TESTS |= frozenset({("proxy.test.ts", 'download proxy permits only canonical UUID GET without suppressing authentication challenges')})


VERIFICATION_TITLES = ('verification keyboard all outcomes refresh CSRF use empty authenticated POST and accessible observations', 'verification malformed schema headers statuses and network failure never claim confirmed integrity or retry', 'verification cancelled or failed CSRF never posts and duplicate clicks remain single operations', 'verification late headers and 401 cannot affect new routes logout or distinct account UUIDs', 'verification body cancellation timeout and independent download never expose stale observations', 'verification role gates and real proxy deny GET query slash and unsupported methods')
EXPECTED_TESTS |= frozenset(("verify.spec.ts", (), title, project) for title in VERIFICATION_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(("verify.test.ts", title) for title in ('verification exact empty POST uses explicit Basic fresh session CSRF and all five outcomes', 'verification strict schema headers statuses and byte bounds fail without diagnostics or retry', 'verification failed invalid and cancelled CSRF never dispatches POST', 'verification stale headers and 401 cannot clear distinct accounts or a new route', 'verification bounded JSON consumption cancels through EOF timeout logout and account changes', 'verification network loss overflow and independent concurrent operations never retry', 'verification invalid identifiers and ineligible roles do not dispatch any operation'))
EXPECTED_NODE_TESTS |= frozenset({("verify.test.ts", 'verification header timeouts and CSRF network failure stop without automatic retry' )})
EXPECTED_NODE_TESTS |= frozenset({("proxy.test.ts", 'verification proxy allows only canonical POST and cookie-bearing Basic 401 suppression')})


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
EXPECTED_TESTS |= frozenset(('custody.spec.ts', (), title, project) for title in CUSTODY_TITLES for project in REQUIRED_PROJECTS)
EXPECTED_NODE_TESTS |= frozenset(('custody.test.ts', title) for title in (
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
))
EXPECTED_NODE_TESTS |= frozenset({('proxy.test.ts', 'custody proxy permits exact history and commands with narrowly scoped challenge suppression')})
EXPECTED_NODE_TESTS |= frozenset(('auth-monitor.test.ts', title) for title in (
    'page-cancelled interception is counted without failing the monitor',
    'any other continue error fails the monitor, including near-miss messages',
    'native challenges are counted, cancelled and fail the monitor',
    'challenge cancellation errors stay strict even with the tolerated message',
    'paused hook runs before continuing and its failure fails the monitor',
))


def check_node_report(root: ET.Element) -> None:
    require(root.tag == 'testsuites' and not root.attrib)
    require(not root.text or root.text.isspace())
    seen = set()
    for case in root:
        require(case.tag == 'testcase' and len(case) == 0)
        require(not case.text or case.text.isspace())
        require(set(case.attrib) == {'name', 'file', 'classname', 'time'})
        require(case.attrib.get('classname') == 'test')
        file = case.attrib['file'].replace('\\', '/')
        require(len(file.split('/')) >= 2 and file.split('/')[-2] == 'tests')
        identity = (file.split('/')[-1], case.attrib['name'])
        require(identity in EXPECTED_NODE_TESTS and identity not in seen)
        duration = float(case.attrib['time'])
        require(math.isfinite(duration) and duration >= 0)
        seen.add(identity)
    require(seen == EXPECTED_NODE_TESTS)


def require(condition: bool) -> None:
    if not condition:
        raise ValueError("Browser tests incomplete")


def check_browser_report(report: dict) -> None:
    require(isinstance(report, dict))
    config = report["config"]
    require(isinstance(config, dict) and config["forbidOnly"] is True)
    require(config["shard"] is None)
    projects = config["projects"]
    require(isinstance(projects, list) and len(projects) == len(REQUIRED_PROJECTS))
    for project in projects:
        require(isinstance(project, dict))
        require(project["id"] == project["name"])
        require(project["repeatEach"] == 1 and project["retries"] == 0)
    require({project["name"] for project in projects} == REQUIRED_PROJECTS)
    require(report["errors"] == [])
    seen = set()

    def visit(suites: list, parents: tuple = ()) -> None:
        require(isinstance(suites, list))
        for suite in suites:
            require(isinstance(suite, dict))
            require(isinstance(suite["title"], str) and isinstance(suite["file"], str))
            # The outer suite represents the file, subsequent suites are describes.
            path = parents + (suite["title"],)
            specs = suite["specs"]
            require(isinstance(specs, list))
            for spec in specs:
                require(isinstance(spec, dict))
                require(spec["ok"] is True)
                require(isinstance(spec["file"], str) and isinstance(spec["title"], str))
                tests = spec["tests"]
                require(isinstance(tests, list) and bool(tests))
                for test in tests:
                    require(isinstance(test, dict))
                    require(isinstance(test["projectName"], str))
                    identity = (spec["file"], path[1:], spec["title"], test["projectName"])
                    require(identity in EXPECTED_TESTS and identity not in seen)
                    require(test["projectId"] == test["projectName"])
                    require(test["expectedStatus"] == "passed" and test["status"] == "expected")
                    results = test["results"]
                    require(isinstance(results, list) and len(results) == 1)
                    result = results[0]
                    require(isinstance(result, dict))
                    require(result["status"] == "passed" and result["retry"] == 0)
                    require(result["errors"] == [] and "error" not in result)
                    seen.add(identity)
            # Playwright omits suites on leaf nodes.
            visit(suite.get("suites", []), path)

    visit(report["suites"])
    require(seen == EXPECTED_TESTS)
    stats = report["stats"]
    require(isinstance(stats, dict))
    for field, expected in (("expected", len(seen)), ("skipped", 0),
                            ("unexpected", 0), ("flaky", 0)):
        require(type(stats[field]) is int and stats[field] == expected)


def check_reports(directory: Path) -> None:
    root = ET.parse(directory / "proxy-results.xml").getroot()
    check_node_report(root)
    report = json.loads((directory / "test-results/browser.json").read_text(encoding="utf-8"))
    check_browser_report(report)


if __name__ == "__main__":
    try:
        check_reports(Path.cwd())
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError):
        raise SystemExit("Frontend report gate failed: missing, invalid, failed or skipped tests") from None
    print("Frontend report gate passed: proxy and browser tests completed without skips")
