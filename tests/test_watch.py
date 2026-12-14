from datetime import UTC, datetime

from helpers import FakeWeb
from test_check import CLEAN, WORM

from suplens import cli, http
from suplens.github import IssueTracker
from suplens.watch import _cell, recent_versions, run_watch, step_summary


class FakeGitHub:
    def __init__(self, titles=(), unlabelled=()):
        self.titles = list(titles)
        self.unlabelled = list(unlabelled)
        self.created = []
        self.labels = []

    def __call__(self, method, url, payload):
        if method == "GET" and "/search/issues" in url:
            return {"items": [{"title": t} for t in self.unlabelled]}
        if method == "GET":
            return [{"title": t} for t in self.titles] if url.endswith("page=1") else []
        if url.endswith("/labels"):
            self.labels.append(payload["name"])
            return payload
        self.created.append(payload)
        self.titles.append(payload["title"])
        return {"html_url": f"https://github.com/acme/widget/issues/{len(self.created)}"}


def _web():
    web = FakeWeb()
    web.publish("widget", {"1.0.0": CLEAN, "1.0.1": WORM})  # dated 2026-01-01 and 2026-01-02
    web.repo_archive("acme/widget", "v1.0.0", CLEAN)
    return web


SINCE = datetime(2026, 1, 2, tzinfo=UTC)


def test_recent_versions():
    packument = {
        "versions": {"1.0.0": {}, "1.1.0": {}, "1.2.0": {}},
        "time": {
            "created": "2025-01-01T00:00:00Z",
            "1.0.0": "2025-12-31T00:00:00.000Z",
            "1.2.0": "2026-01-03T00:00:00.000Z",
            "1.1.0": "2026-01-02T00:00:00.000Z",
        },
    }
    assert recent_versions(packument, SINCE) == ["1.1.0", "1.2.0"]


def test_watch_opens_one_issue_per_flagged_release():
    gh = FakeGitHub()
    tracker = IssueTracker("acme/widget", gh)
    outcome = run_watch(["widget"], since=SINCE, tracker=tracker, fetch=_web(), log=lambda _: None)
    assert [r.release.version for r in outcome.flagged] == ["1.0.1"]
    assert len(gh.created) == 1
    issue = gh.created[0]
    assert issue["title"] == "SupLens: widget@1.0.1 needs a look"
    assert issue["labels"] == ["suplens"]
    assert "postinstall" in issue["body"] and "| high |" in issue["body"]

    # The next scheduled run sees the same release again: no duplicate issue, and the job
    # doesn't fail again for an alarm that is already raised.
    again = run_watch(["widget"], since=SINCE, tracker=tracker, fetch=_web(), log=lambda _: None)
    assert not again.flagged and not again.issues
    assert [r.release.version for r in again.already_reported] == ["1.0.1"]
    assert "already reported" in step_summary(again)
    assert len(gh.created) == 1


def test_watch_without_new_releases():
    later = datetime(2026, 6, 1, tzinfo=UTC)
    outcome = run_watch(["widget"], since=later, fetch=_web(), log=lambda _: None)
    assert outcome.checked == [] and outcome.flagged == []
    assert "No new release" in step_summary(outcome)


def test_watch_records_errors_and_keeps_going():
    outcome = run_watch(["missing", "widget"], since=SINCE, fetch=_web(), log=lambda _: None)
    assert outcome.errors and outcome.errors[0].startswith("missing:")
    assert outcome.flagged


def test_watch_cli_reads_manifest(tmp_path, monkeypatch):
    manifest = tmp_path / "package.json"
    manifest.write_text('{"name": "widget"}')
    seen = {}

    def fake_run_watch(packages, **kwargs):
        seen["packages"] = packages
        from suplens.watch import WatchOutcome

        return WatchOutcome([], [], [], [])

    monkeypatch.setattr("suplens.watch.run_watch", fake_run_watch)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert cli.main(["watch", "--manifest", str(manifest)]) == 0
    assert seen["packages"] == ["widget"]


class BrokenGitHub(FakeGitHub):
    def __init__(self, fail_get=False, fail_post=False):
        super().__init__()
        self.fail_get, self.fail_post = fail_get, fail_post

    def __call__(self, method, url, payload):
        if (method == "GET" and self.fail_get) or (method == "POST" and self.fail_post):
            raise RuntimeError(f"{method} failed")
        return super().__call__(method, url, payload)


def _two_packages():
    web = _web()
    web.publish("other", {"1.0.0": CLEAN, "1.0.1": WORM})
    return web


def test_issue_creation_failure_keeps_watching():
    tracker = IssueTracker("acme/widget", BrokenGitHub(fail_post=True))
    outcome = run_watch(
        ["widget", "other"], since=SINCE, tracker=tracker, fetch=_two_packages(), log=lambda _: None
    )
    assert [r.release.name for r in outcome.flagged] == ["widget", "other"]
    assert len([e for e in outcome.errors if "cannot open an issue" in e]) == 2
    assert "cannot open an issue" in step_summary(outcome)


def test_issue_listing_failure_keeps_watching_without_opening_issues():
    gh = BrokenGitHub(fail_get=True)
    outcome = run_watch(
        ["widget", "other"],
        since=SINCE,
        tracker=IssueTracker("acme/widget", gh),
        fetch=_two_packages(),
        log=lambda _: None,
    )
    assert len(outcome.flagged) == 2 and gh.created == []
    assert "cannot list existing issues" in outcome.errors[0]


def test_incomplete_checks_are_reported():
    web = _web()

    def fetch(url):
        if "codeload" in url:
            raise http.HTTPError(url, 403, "Forbidden")
        return web(url)

    later = datetime(2026, 1, 1, tzinfo=UTC)
    outcome = run_watch(["widget"], since=later, fetch=fetch, log=lambda _: None)
    assert any("widget@1.0.0" in e and "source repository" in e for e in outcome.errors)
    assert "(incomplete)" in step_summary(outcome)


def test_cells_render_literally():
    cell = _cell("@evil/pkg [click](https://x.test) <img src=x> | **bold** `code`")
    for raw in ("@", "[", "]", "<", ">", "|", "*", "`"):
        assert raw not in cell
    assert "&#64;evil/pkg" in cell


def test_watch_opens_an_issue_for_an_untagged_worm_release():
    web = FakeWeb()
    web.publish("widget", {"1.0.0": CLEAN, "1.0.1": WORM}, git_heads={"1.0.1": "f00d"})
    gh = FakeGitHub()
    outcome = run_watch(
        ["widget"],
        since=SINCE,
        tracker=IssueTracker("acme/widget", gh),
        fetch=web,
        log=lambda _: None,
    )
    assert outcome.flagged and len(gh.created) == 1
    body = gh.created[0]["body"]
    assert "commit f00d" in body


def test_watch_opens_an_issue_for_a_tampered_tarball():
    web = _web()
    url = "https://registry.npmjs.org/widget/-/widget-1.0.1.tgz"
    web.routes[url] = web.routes[url] + b"x"
    gh = FakeGitHub()
    outcome = run_watch(
        ["widget"],
        since=SINCE,
        tracker=IssueTracker("acme/widget", gh),
        fetch=web,
        log=lambda _: None,
    )
    assert outcome.flagged and not outcome.errors
    assert "integrity" in gh.created[0]["body"]


def test_watch_creates_the_label_and_dedups_unlabelled_issues():
    gh = FakeGitHub(unlabelled=["SupLens: widget@1.0.1 needs a look"])
    outcome = run_watch(
        ["widget"],
        since=SINCE,
        tracker=IssueTracker("acme/widget", gh),
        fetch=_web(),
        log=lambda _: None,
    )
    assert gh.labels == ["suplens"]
    assert gh.created == [] and outcome.already_reported


def test_search_failure_does_not_block_issues():
    class NoSearch(FakeGitHub):
        def __call__(self, method, url, payload):
            if "/search/" in url or url.endswith("/labels"):
                raise RuntimeError("forbidden")
            return super().__call__(method, url, payload)

    gh = NoSearch()
    outcome = run_watch(
        ["widget"],
        since=SINCE,
        tracker=IssueTracker("acme/widget", gh),
        fetch=_web(),
        log=lambda _: None,
    )
    assert len(gh.created) == 1 and not outcome.errors
