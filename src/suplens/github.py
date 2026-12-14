"""Just enough of the GitHub REST API to open one issue per flagged release."""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Callable

from suplens import http

API = "https://api.github.com"
LABEL = "suplens"

# (method, url, json body or None) -> parsed JSON response
Requester = Callable[[str, str, dict | None], object]


def token_requester(token: str) -> Requester:
    def send(method: str, url: str, payload: dict | None) -> object:
        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        body = None
        if payload is not None:
            body = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        raw = http.request(url, method=method, headers=headers, body=body)
        return json.loads(raw) if raw else None

    return send


class IssueTracker:
    def __init__(self, repo: str, send: Requester) -> None:
        self.repo = repo
        self.send = send

    def ensure_label(self) -> None:
        """Create the ``suplens`` label if it's missing (GitHub drops unknown labels silently
        for some tokens). Best effort: a failure here only weakens deduplication."""
        try:
            self.send(
                "POST",
                f"{API}/repos/{self.repo}/labels",
                {"name": LABEL, "color": "d93f0b", "description": "Releases flagged by SupLens"},
            )
        except Exception:  # noqa: BLE001 (422 when it already exists)
            pass

    def existing_titles(self) -> set[str]:
        """Titles of SupLens issues, open or closed.

        Labelled issues are listed first (a failure there is an error, raised to the caller).
        Then, in case the label was missing or removed, a title search adds any issue opened
        under the same title without it.
        """
        titles: set[str] = set()
        for page in range(1, 11):
            url = (
                f"{API}/repos/{self.repo}/issues?labels={LABEL}&state=all&per_page=100&page={page}"
            )
            batch = self.send("GET", url, None)
            if not isinstance(batch, list) or not batch:
                break
            titles.update(item.get("title", "") for item in batch if isinstance(item, dict))
            if len(batch) < 100:
                break
        query = urllib.parse.quote(f'repo:{self.repo} is:issue in:title "SupLens:"')
        try:
            found = self.send("GET", f"{API}/search/issues?q={query}&per_page=100", None)
        except Exception:  # noqa: BLE001 (best effort, the labelled list already worked)
            found = None
        if isinstance(found, dict):
            titles.update(
                item.get("title", "") for item in found.get("items", []) if isinstance(item, dict)
            )
        return titles

    def open(self, title: str, body: str) -> str | None:
        created = self.send(
            "POST",
            f"{API}/repos/{self.repo}/issues",
            {"title": title, "body": body, "labels": [LABEL]},
        )
        return created.get("html_url") if isinstance(created, dict) else None
