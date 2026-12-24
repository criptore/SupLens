"""Inert reconstructions of real npm account takeovers.

Each test keeps the *shape* of the attack (what changed, who published, how fast) and none of
the payload. benchmarks/replay_attacks.py runs SupLens on the real releases.
"""

import json

from helpers import FakeWeb, package_json

from suplens.check import check_release
from suplens.findings import Severity

CODE = {"index.js": "module.exports = 1;\n"}
CLEAN = {"package.json": package_json(dependencies={"form-data": "^4"}), **CODE}
WITH_DEP = {
    "package.json": package_json(dependencies={"form-data": "^4", "plain-widget": "^4.2.1"}),
    **CODE,
}


def _check(web, version):
    result = check_release("widget", version, compare_source=False, fetch=web)
    return result, {f.rule: f for f in result.findings}


def _axios_like(*, dep_born="2026-03-30T05:57:32.867Z", dep_owner="mallory", **kwargs):
    """axios 1.14.1, March 2026: the only change is a dependency created the day before."""
    web = FakeWeb()
    times = {"1.14.0": "2026-03-27T19:01:40.915Z", "1.14.1": "2026-03-31T00:21:58.168Z"}
    web.publish("widget", {"1.14.0": CLEAN, "1.14.1": WITH_DEP}, times=times, **kwargs)
    web.publish(
        "plain-widget", {"4.2.1": CODE}, times={"4.2.1": dep_born}, maintainers=(dep_owner,)
    )
    return web


def test_axios_brand_new_dependency():
    result, found = _check(_axios_like(), "1.14.1")
    assert result.verdict == "suspicious"
    assert found["young-dependency"].severity == Severity.HIGH
    assert "18 hours before" in found["young-dependency"].message


def test_established_dependency_is_fine():
    result, found = _check(_axios_like(dep_born="2020-01-01T00:00:00.000Z"), "1.14.1")
    assert result.verdict == "ok" and "young-dependency" not in found


def test_young_dependency_from_the_same_maintainer_is_medium():
    result, found = _check(_axios_like(dep_owner="alice"), "1.14.1")
    assert result.verdict == "review"
    assert found["young-dependency"].severity == Severity.MEDIUM


def test_unknown_age_of_a_new_dependency_is_an_incomplete_check():
    web = _axios_like()
    del web.routes["https://registry.npmjs.org/plain-widget"]
    result, _ = _check(web, "1.14.1")
    assert not result.complete and "plain-widget" in result.errors[0]


def test_axios_provenance_dropped():
    web = FakeWeb()
    web.publish("widget", {"1.0.0": CLEAN, "1.0.1": CLEAN}, provenance=("1.0.0",))
    result, found = _check(web, "1.0.1")
    assert result.verdict == "suspicious"
    assert "alice" in found["provenance-dropped"].message


def test_provenance_dropped_by_a_ci_release_is_medium():
    web = FakeWeb()
    web.publish(
        "widget",
        {"1.0.0": CLEAN, "1.0.1": CLEAN},
        provenance=("1.0.0",),
        publisher="GitHub Actions",
    )
    result, found = _check(web, "1.0.1")
    assert result.verdict == "review"
    assert found["provenance-dropped"].severity == Severity.MEDIUM


def test_provenance_kept_or_never_used_is_fine():
    for provenance in ((), ("1.0.1",), ("1.0.0", "1.0.1")):
        web = FakeWeb()
        web.publish("widget", {"1.0.0": CLEAN, "1.0.1": CLEAN}, provenance=provenance)
        assert "provenance-dropped" not in _check(web, "1.0.1")[1]


def test_shai_hulud_second_version_of_a_burst():
    """@ctrl/tinycolor 4.1.1 then 4.1.2, 21 minutes apart, September 2025."""
    worm = {
        "package.json": package_json(scripts={"postinstall": "node bundle.js"}),
        "bundle.js": "/* inert */",
        **CODE,
    }
    web = FakeWeb()
    web.publish(
        "widget",
        {"4.1.0": CLEAN, "4.1.1": worm, "4.1.2": worm},
        times={
            "4.1.0": "2024-01-01T00:00:00.000Z",
            "4.1.1": "2025-09-15T19:52:46.624Z",
            "4.1.2": "2025-09-15T20:13:43.540Z",
        },
    )
    result, found = _check(web, "4.1.2")
    assert result.previous_version == "4.1.0"
    assert result.verdict == "suspicious" and "install-script" in found


def test_malformed_registry_metadata_does_not_crash():
    web = _axios_like()
    url = "https://registry.npmjs.org/widget"
    data = json.loads(web.routes[url])
    data["maintainers"] = "alice"
    data["versions"]["1.14.1"]["_npmUser"] = "alice"
    web.routes[url] = json.dumps(data).encode()
    assert _check(web, "1.14.1")[0].verdict == "suspicious"
