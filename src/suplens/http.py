"""Minimal HTTP helper built on the standard library, with a size cap."""

from __future__ import annotations

import urllib.error
import urllib.request

from suplens import __version__

USER_AGENT = f"suplens/{__version__} (+https://github.com/criptore/SupLens)"
MAX_DOWNLOAD = 256 * 1024 * 1024
TIMEOUT = 60


class HTTPError(RuntimeError):
    """A request failed. ``status`` is the HTTP status, or ``None`` for network errors."""

    def __init__(self, url: str, status: int | None, reason: str) -> None:
        super().__init__(f"{url} failed: {status or ''} {reason}".replace("  ", " "))
        self.url = url
        self.status = status


class ResponseTooLarge(HTTPError):
    """The response is bigger than the caller's limit."""


def request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    max_bytes: int = MAX_DOWNLOAD,
) -> bytes:
    """Send a request and return the response body. Raises :class:`HTTPError`."""
    all_headers = {"User-Agent": USER_AGENT, "Accept": "*/*", **(headers or {})}
    req = urllib.request.Request(url, data=body, headers=all_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as response:  # noqa: S310
            data = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise HTTPError(url, exc.code, str(exc.reason)) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HTTPError(url, None, str(exc)) from exc
    if len(data) > max_bytes:
        raise ResponseTooLarge(url, None, f"response is larger than {max_bytes} bytes")
    return data


def get(url: str) -> bytes:
    """Download ``url`` anonymously."""
    return request(url)
