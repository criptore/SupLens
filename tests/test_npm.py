from datetime import UTC, datetime

import pytest
from helpers import FakeWeb, integrity, make_tgz

from suplens.npm import (
    NpmError,
    first_published,
    get_release,
    packument_url,
    previous_version,
    semver_key,
    verify_integrity,
)


def test_packument_url_encodes_scoped_names():
    assert (
        packument_url("@tanstack/query-core") == "https://registry.npmjs.org/@tanstack%2Fquery-core"
    )


def test_semver_ordering():
    ordered = [
        "1.0.0-alpha",
        "1.0.0-alpha.1",
        "1.0.0-beta",
        "1.0.0-beta.2",
        "1.0.0-beta.11",
        "1.0.0",
        "1.0.1",
        "1.10.0",
    ]
    assert sorted(reversed(ordered), key=semver_key) == ordered
    assert semver_key("not-a-version") is None


def test_previous_version_ignores_later_and_higher_lines():
    packument = {
        "versions": dict.fromkeys(["1.0.0", "1.0.1", "2.0.0", "1.0.2"], {}),
        "time": {
            "1.0.0": "2026-01-01",
            "1.0.1": "2026-01-02",
            "2.0.0": "2026-01-13",
            "1.0.2": "2026-01-14",
        },
    }
    # A 1.x backport published after 2.0.0 is compared with the 1.x line.
    assert previous_version(packument, "1.0.2") == "1.0.1"
    assert previous_version(packument, "2.0.0") == "1.0.1"
    assert previous_version(packument, "1.0.0") is None


def test_previous_version_skips_releases_from_the_same_burst():
    # A worm published 1.0.1 and 1.0.2 minutes apart: comparing them would show nothing new.
    packument = {
        "versions": dict.fromkeys(["0.9.0", "1.0.0", "1.0.1", "1.0.2"], {}),
        "time": {
            "created": "2025-01-01T00:00:00.000Z",
            "0.9.0": "2025-01-01T00:00:00.000Z",
            "1.0.0": "2025-02-01T00:00:00.000Z",
            "1.0.1": "2025-09-15T19:52:46.624Z",
            "1.0.2": "2025-09-15T20:13:43.540Z",
        },
    }
    assert previous_version(packument, "1.0.2") == "1.0.0"
    assert previous_version(packument, "1.0.1") == "1.0.0"
    # Nothing older to compare with: the recent release is better than no baseline.
    del packument["versions"]["1.0.0"], packument["versions"]["0.9.0"]
    assert previous_version(packument, "1.0.2") == "1.0.1"


def test_first_published_ignores_the_reset_created_date():
    # npm replaced plain-crypto-js with a placeholder and `created` moved to that day.
    packument = {
        "time": {
            "created": "2026-03-31T04:26:32.907Z",
            "modified": "2026-03-31T04:26:35.731Z",
            "4.2.0": "2026-03-30T05:57:32.867Z",
            "0.0.1-security.0": "2026-03-31T04:26:33.055Z",
        }
    }
    assert first_published(packument) == datetime(2026, 3, 30, 5, 57, 32, 867000, tzinfo=UTC)
    assert first_published({}) is None


def test_verify_integrity():
    data = b"tarball"
    verify_integrity(data, integrity(data), None)
    with pytest.raises(NpmError):
        verify_integrity(b"tampered", integrity(data), None)
    with pytest.raises(NpmError):
        verify_integrity(data, None, None)


def test_get_release_resolves_dist_tags():
    web = FakeWeb()
    web.publish(
        "widget",
        {"1.0.0": {"index.js": "a"}, "1.1.0": {"index.js": "b"}},
        git_heads={"1.1.0": "abc"},
    )
    release = get_release("widget", "latest", fetch=web)
    assert release.version == "1.1.0"
    assert release.previous_version == "1.0.0"
    assert release.git_head == "abc"
    assert release.repository_url == "git+https://github.com/acme/widget.git"


def test_get_release_unknown():
    web = FakeWeb()
    web.publish("widget", {"1.0.0": {"index.js": "a"}})
    with pytest.raises(NpmError):
        get_release("widget", "9.9.9", fetch=web)
    with pytest.raises(NpmError):
        get_release("nope", "1.0.0", fetch=web)


def test_make_tgz_roundtrip_sanity():
    assert make_tgz({"a": "b"})[:2] == b"\x1f\x8b"


def test_missing_latest_tag_is_an_npm_error():
    web = FakeWeb()
    web.publish("widget", {"1.0.0": {"index.js": "a"}})
    import json

    url = "https://registry.npmjs.org/widget"
    data = json.loads(web.routes[url])
    data["dist-tags"] = {}
    web.routes[url] = json.dumps(data).encode()
    with pytest.raises(NpmError):
        get_release("widget", "latest", fetch=web)
