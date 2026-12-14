from helpers import package_json

from suplens.compare import compare_releases, compare_with_source
from suplens.findings import Severity, verdict


def _by_rule(findings):
    return {f.rule: f for f in findings}


def test_new_postinstall_is_high():
    old = {"package.json": package_json().encode()}
    new = {"package.json": package_json(scripts={"postinstall": "node setup.js"}).encode()}
    found = _by_rule(compare_releases(new, old, old_version="1.0.0"))
    assert found["install-script"].severity == Severity.HIGH
    assert "postinstall" in found["install-script"].message


def test_unchanged_release_is_clean():
    files = {"package.json": package_json().encode(), "index.js": b"module.exports = 1"}
    assert compare_releases(files, dict(files), old_version="1.0.0") == []


def test_new_binary_and_workflow():
    old = {"index.js": b"1"}
    new = {
        "index.js": b"1",
        "bin/helper": b"\x7fELF....",
        ".github/workflows/shai-hulud.yml": b"on: push",
    }
    found = _by_rule(compare_releases(new, old, old_version="1.0.0"))
    assert found["binary"].path == "bin/helper"
    assert found["risky-file"].path == ".github/workflows/shai-hulud.yml"


def test_remote_dependency():
    old = {"package.json": package_json(dependencies={"a": "^1"}).encode()}
    new = {"package.json": package_json(dependencies={"a": "^1", "b": "github:evil/b"}).encode()}
    found = _by_rule(compare_releases(new, old, old_version="1.0.0"))
    assert found["remote-dependency"].severity == Severity.MEDIUM
    assert found["new-dependencies"].evidence == ["b"]


def test_source_match_is_clean():
    files = {"package.json": package_json().encode(), "index.js": b"module.exports = 1\n"}
    source = {**files, "index.js": b"module.exports = 1\r\n", "test/a.js": b"t"}
    assert verdict(compare_with_source(files, source, ref="v1.0.0")) == "ok"


def test_file_missing_from_repo_without_build_step_is_high():
    package = {"package.json": package_json().encode(), "index.js": b"1", "setup.js": b"x"}
    source = {"package.json": package_json().encode(), "index.js": b"1"}
    found = _by_rule(compare_with_source(package, source, ref="v1.0.0"))
    assert found["file-not-in-repo"].severity == Severity.HIGH
    assert found["file-not-in-repo"].evidence == ["setup.js"]


def test_build_output_is_expected():
    pkg = package_json(scripts={"build": "tsc"}).encode()
    package = {"package.json": pkg, "dist/index.js": b"x", "index.js": b"y", "index.d.ts": b"z"}
    source = {"package.json": pkg, "src/index.ts": b"export {}", "tsconfig.json": b"{}"}
    findings = compare_with_source(package, source, ref="v1.0.0")
    assert verdict(findings) == "ok"
    assert _by_rule(findings)["build-output"].severity == Severity.INFO


def test_install_script_not_in_repo():
    package = {"package.json": package_json(scripts={"preinstall": "node x.js"}).encode()}
    source = {"package.json": package_json().encode()}
    found = _by_rule(compare_with_source(package, source, ref="v1.0.0"))
    assert found["install-script"].severity == Severity.HIGH


def test_existing_dependency_switched_to_git():
    old = {"package.json": package_json(dependencies={"a": "^1"}).encode()}
    new = {"package.json": package_json(dependencies={"a": "github:evil/a"}).encode()}
    found = _by_rule(compare_releases(new, old, old_version="1.0.0"))
    assert found["remote-dependency"].evidence == ["a: ^1 -> github:evil/a"]
    assert verdict(list(found.values())) == "review"


def test_dependency_spec_differs_from_repo():
    package = {
        "package.json": package_json(dependencies={"a": "git+https://x.test/a.git"}).encode()
    }
    source = {"package.json": package_json(dependencies={"a": "^1"}).encode()}
    found = _by_rule(compare_with_source(package, source, ref="v1.0.0"))
    assert found["remote-dependency"].severity == Severity.MEDIUM


def test_existing_file_turning_binary():
    old = {"index.js": b"module.exports = 1"}
    new = {"index.js": b"\x7fELF\x02\x01\x00\x00"}
    findings = compare_releases(new, old, old_version="1.0.0")
    assert _by_rule(findings)["binary"].path == "index.js"
    assert verdict(findings) == "review"


def test_binary_staying_binary_is_not_flagged():
    old = {"addon.node": b"\x7fELF old"}
    new = {"addon.node": b"\x7fELF new"}
    assert compare_releases(new, old, old_version="1.0.0") == []
