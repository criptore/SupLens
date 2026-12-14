from datetime import UTC, datetime

from helpers import FakeWeb
from test_check import CLEAN, WORM

from suplens import cli
from suplens.github import IssueTracker
from suplens.watch import recent_versions, run_watch, step_summary


class FakeGitHub:
    def __init__(self, titles=()):
        self.titles = list(titles)
        self.created = []

    def __call__(self, method, url, payload):
        if method == "GET":
            return [{"title": t} for t in self.titles] if url.endswith("page=1") else []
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

    # The next scheduled run sees the same release again: no duplicate issue.
    again = run_watch(["widget"], since=SINCE, tracker=tracker, fetch=_web(), log=lambda _: None)
    assert again.flagged and not again.issues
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
