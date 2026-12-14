import pytest

from suplens import __version__
from suplens import check as check_module
from suplens.cli import PackageSpec, main, parse_spec
from suplens.findings import Finding, Severity
from suplens.npm import NpmError


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("axios@1.8.2", PackageSpec("axios", "1.8.2")),
        ("@tanstack/query-core@5.0.0", PackageSpec("@tanstack/query-core", "5.0.0")),
        ("left-pad@1.3.0-beta.1", PackageSpec("left-pad", "1.3.0-beta.1")),
        ("left-pad@latest", PackageSpec("left-pad", "latest")),
    ],
)
def test_parse_spec_valid(raw, expected):
    assert parse_spec(raw) == expected


@pytest.mark.parametrize("raw", ["axios", "axios@", "@scope/pkg", "@1.0.0", "Bad Name@1.0.0"])
def test_parse_spec_invalid(raw):
    with pytest.raises(ValueError):
        parse_spec(raw)


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_check_rejects_bad_spec():
    with pytest.raises(SystemExit) as exc:
        main(["check", "axios"])
    assert exc.value.code == 2


class _FakeResult:
    def __init__(self, findings, errors=()):
        self.findings = findings
        self.errors = list(errors)
        self.complete = not self.errors

    @property
    def verdict(self):
        from suplens.findings import verdict

        return verdict(self.findings)


@pytest.mark.parametrize(
    ("severity", "fail_on", "code"),
    [
        (Severity.HIGH, "suspicious", 1),
        (Severity.MEDIUM, "suspicious", 0),
        (Severity.MEDIUM, "review", 1),
        (Severity.HIGH, "never", 0),
    ],
)
def test_exit_codes(monkeypatch, severity, fail_on, code):
    result = _FakeResult([Finding("x", severity, "msg")])
    monkeypatch.setattr(check_module, "check_release", lambda *a, **k: result)
    monkeypatch.setattr("suplens.report.to_text", lambda r, show_info=False: "out")
    assert main(["check", "widget@1.0.0", "--fail-on", fail_on]) == code


def test_errors_exit_3(monkeypatch, capsys):
    def boom(*a, **k):
        raise NpmError("package 'widget' not found on the npm registry")

    monkeypatch.setattr(check_module, "check_release", boom)
    assert main(["check", "widget@1.0.0"]) == 3
    assert "not found" in capsys.readouterr().err


def test_incomplete_check_is_not_a_clean_pass(monkeypatch):
    result = _FakeResult([], errors=["could not compare with the source repository: 403"])
    monkeypatch.setattr(check_module, "check_release", lambda *a, **k: result)
    monkeypatch.setattr("suplens.report.to_text", lambda r, show_info=False: "out")
    assert main(["check", "widget@1.0.0"]) == 3


def test_incomplete_check_still_reports_flags(monkeypatch):
    result = _FakeResult([Finding("x", Severity.HIGH, "msg")], errors=["boom"])
    monkeypatch.setattr(check_module, "check_release", lambda *a, **k: result)
    monkeypatch.setattr("suplens.report.to_text", lambda r, show_info=False: "out")
    assert main(["check", "widget@1.0.0"]) == 1
