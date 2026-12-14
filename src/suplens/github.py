"""Just enough of the GitHub REST API to open one issue per flagged release."""

from __future__ import annotations

import json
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

    def existing_titles(self) -> set[str]:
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
        return titles

    def open(self, title: str, body: str) -> str | None:
        created = self.send(
            "POST",
            f"{API}/repos/{self.repo}/issues",
            {"title": title, "body": body, "labels": [LABEL]},
        )
        return created.get("html_url") if isinstance(created, dict) else None
