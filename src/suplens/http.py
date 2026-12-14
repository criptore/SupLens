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
        super().__init__(f"GET {url} failed: {status or ''} {reason}".replace("  ", " "))
        self.url = url
        self.status = status


def get(url: str, *, accept: str = "*/*", max_bytes: int = MAX_DOWNLOAD) -> bytes:
    """Download ``url`` and return the body. Raises :class:`HTTPError`."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:  # noqa: S310
            body = response.read(max_bytes + 1)
    except urllib.error.HTTPError as exc:
        raise HTTPError(url, exc.code, str(exc.reason)) from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise HTTPError(url, None, str(exc)) from exc
    if len(body) > max_bytes:
        raise HTTPError(url, None, f"response is larger than {max_bytes} bytes")
    return body
