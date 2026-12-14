import pytest
from helpers import FakeWeb

from suplens.npm import Release
from suplens.source import GitHubRepo, SourceError, candidate_tags, find_source, parse_github_url


@pytest.mark.parametrize(
    "url",
    [
        "git+https://github.com/acme/widget.git",
        "https://github.com/acme/widget",
        "git://github.com/acme/widget.git",
        "git+ssh://git@github.com/acme/widget.git",
        "git@github.com:acme/widget.git",
        "github:acme/widget",
        "acme/widget",
        "https://github.com/acme/widget.git#main",
    ],
)
def test_parse_github_url(url):
    assert parse_github_url(url) == GitHubRepo("acme", "widget")


@pytest.mark.parametrize("url", [None, "", "https://gitlab.com/acme/widget", "not a url at all"])
def test_parse_github_url_rejects(url):
    assert parse_github_url(url) is None


def test_candidate_tags_for_monorepos():
    tags = candidate_tags("@acme/widget", "1.2.3")
    assert tags[:2] == ["v1.2.3", "1.2.3"]
    assert "@acme/widget@1.2.3" in tags and "widget@1.2.3" in tags


def _release(**kw):
    base = dict(
        name="widget",
        version="1.0.0",
        tarball_url="",
        integrity=None,
        shasum=None,
        repository_url="https://github.com/acme/widget",
        repository_directory=None,
        git_head=None,
        published_at=None,
        previous_version=None,
    )
    return Release(**{**base, **kw})


def test_prefers_git_head():
    web = FakeWeb()
    web.repo_archive("acme/widget", "abc123", {"index.js": "x"})
    web.repo_archive("acme/widget", "v1.0.0", {"index.js": "y"})
    lookup = find_source(_release(git_head="abc123"), fetch=web)
    assert lookup.tree.ref == "abc123" and lookup.tree.ref_kind == "gitHead"
    assert lookup.tree.files == {"index.js": b"x"}


def test_missing_git_head_falls_back_to_tag_and_is_reported():
    web = FakeWeb()
    web.repo_archive("acme/widget", "v1.0.0", {"index.js": "y"})
    lookup = find_source(_release(git_head="deadbeef"), fetch=web)
    assert lookup.git_head_missing
    assert lookup.tree.ref == "v1.0.0"


def test_monorepo_directory():
    web = FakeWeb()
    web.repo_archive("acme/widget", "v1.0.0", {"packages/core/index.js": "x", "README.md": "r"})
    lookup = find_source(_release(repository_directory="packages/core"), fetch=web)
    assert lookup.tree.files == {"index.js": b"x"}


def test_no_repository():
    lookup = find_source(_release(repository_url=None), fetch=FakeWeb())
    assert lookup.repo is None and lookup.tree is None


def test_missing_explicit_ref_is_an_error():
    web = FakeWeb()
    web.repo_archive("acme/widget", "v1.0.0", {"index.js": "y"})
    with pytest.raises(SourceError):
        find_source(_release(), ref_override="v1.0.O", fetch=web)


def test_monorepo_directory_with_dot_prefix():
    web = FakeWeb()
    web.repo_archive("acme/widget", "v1.0.0", {"packages/core/index.js": "x"})
    lookup = find_source(_release(repository_directory="./packages/core"), fetch=web)
    assert lookup.tree.files == {"index.js": b"x"}


def test_monorepo_without_directory_finds_the_package():
    web = FakeWeb()
    web.repo_archive(
        "acme/widget",
        "v1.0.0",
        {
            "package.json": '{"name": "widget-monorepo"}',
            "packages/widget/package.json": '{"name": "widget"}',
            "packages/widget/index.js": "x",
            "packages/other/package.json": '{"name": "other"}',
            "node_modules/widget/package.json": '{"name": "widget"}',
        },
    )
    lookup = find_source(_release(), fetch=web)
    assert set(lookup.tree.files) == {"package.json", "index.js"}


def test_root_package_is_kept_when_names_match():
    web = FakeWeb()
    web.repo_archive(
        "acme/widget",
        "v1.0.0",
        {"package.json": '{"name": "widget"}', "examples/a/package.json": '{"name": "widget"}'},
    )
    lookup = find_source(_release(), fetch=web)
    assert "examples/a/package.json" in lookup.tree.files
