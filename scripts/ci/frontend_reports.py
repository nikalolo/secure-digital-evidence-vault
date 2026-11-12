"""Fail closed on missing, skipped or incomplete frontend tests; print no report data."""
import json
from pathlib import Path
import xml.etree.ElementTree as ET


# Explicit coverage contract: file, describe path, test title, project.
# Update only alongside a reviewed change to the browser suite/configuration.
REQUIRED_PROJECTS = frozenset({"desktop", "mobile"})
EXPECTED_TITLES = (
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
    cases = list(root.iter("testcase"))
    if len(cases) < 2 or any(
        node.tag in {"skipped", "failure", "error"} for node in root.iter()
    ):
        raise ValueError("Proxy tests incomplete")
    report = json.loads((directory / "test-results/browser.json").read_text(encoding="utf-8"))
    check_browser_report(report)


if __name__ == "__main__":
    try:
        check_reports(Path.cwd())
    except (OSError, ValueError, KeyError, TypeError, ET.ParseError):
        raise SystemExit("Frontend report gate failed: missing, invalid, failed or skipped tests") from None
    print("Frontend report gate passed: proxy and browser tests completed without skips")
