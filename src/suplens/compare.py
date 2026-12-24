"""The two comparisons at the heart of SupLens.

1. **Release vs. previous release**: what did version N add that N-1 didn't have?
2. **Release vs. source repository**: is every file in the tarball backed by the repository?
"""

from __future__ import annotations

import json
import posixpath
import re
from collections.abc import Mapping
from dataclasses import replace

from suplens.findings import Finding, Severity
from suplens.rules import (
    INSTALL_HOOKS,
    entry_points,
    is_binary,
    is_code,
    new_content_findings,
    risky_path_finding,
)

FileMap = Mapping[str, bytes]

# Files that are commonly generated at build or publish time and never committed.
# Only trusted when the project has a build step; `lib/` is left out because it is often
# hand-written and committed.
_BUILD_DIR_RE = re.compile(
    r"^(?:dist|build|out|esm\d*|cjs|umd|bundles?|types|typings|_esm|_cjs|fesm\d*)/"
)
_GENERATED_RE = re.compile(r"\.(?:d\.[cm]?ts|map|min\.js|min\.css|tsbuildinfo)$")
_SOURCE_EXTS = (".ts", ".tsx", ".mts", ".cts", ".coffee", ".jsx", ".svelte", ".vue")
# Documentation npm always ships. Only plain-text spellings count: license.js or
# lib/history.js are code and are checked like any other file.
_DOC_RE = re.compile(
    r"^(?:readme|license|licence|copying|changelog|changes|history|notice|authors)"
    r"(?:-[\w-]+)?(?:(?:\.[A-Za-z-]+)?\.(?:md|markdown|txt|rst|adoc))?$",
    re.I,
)


def _is_doc(path: str, data: bytes, entries: frozenset[str]) -> bool:
    if path in entries or data.startswith(b"#!"):
        return False
    return bool(_DOC_RE.match(posixpath.basename(path)))


def _package_json(files: FileMap) -> dict:
    raw = files.get("package.json")
    if raw is None:
        return {}
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return {}
    return data if isinstance(data, dict) else {}


def _scripts(pkg: dict) -> dict[str, str]:
    scripts = pkg.get("scripts")
    return {k: str(v) for k, v in scripts.items()} if isinstance(scripts, dict) else {}


def new_registry_dependencies(new: FileMap, old: FileMap) -> list[str]:
    """Runtime dependencies that ``new`` adds and installs by name from the registry."""
    new_deps, old_deps = _deps(_package_json(new)), _deps(_package_json(old))
    return sorted(
        name
        for name, spec in new_deps.items()
        if name not in old_deps and not _REMOTE_SPEC_RE.match(spec)
    )


def _deps(pkg: dict) -> dict[str, str]:
    """Dependencies npm installs: regular, optional, and (npm 7+) peers that
    peerDependenciesMeta doesn't mark optional."""
    deps: dict[str, str] = {}
    for key in ("dependencies", "optionalDependencies"):
        section = pkg.get(key)
        if isinstance(section, dict):
            deps.update({k: str(v) for k, v in section.items()})
    peers, meta = pkg.get("peerDependencies"), pkg.get("peerDependenciesMeta")
    meta = meta if isinstance(meta, dict) else {}
    if isinstance(peers, dict):
        for name, spec in peers.items():
            info = meta.get(name)
            if isinstance(info, dict) and info.get("optional") is True:
                continue
            deps.setdefault(name, str(spec))
    return deps


# Specs that don't install the named package from the registry: URLs, git, local paths, and
# npm: aliases (which install a *different* package under this name).
_REMOTE_SPEC_RE = re.compile(
    r"^(?:https?:|git(?:\+\w+)?:|github:|gitlab:|bitbucket:|file:|link:|npm:"
    r"|[\w-]+/[\w.-]+(?:#|$))"
)


def _remote_severity(spec: str) -> Severity:
    """A published package that starts pulling code from a git or tarball URL bypasses the
    registry altogether, and popular packages don't do it. Aliases and local paths are milder."""
    return Severity.MEDIUM if spec.startswith(("npm:", "file:", "link:")) else Severity.HIGH


def _install_hook_findings(new: dict, old: dict, *, origin: str) -> list[Finding]:
    findings = []
    new_scripts, old_scripts = _scripts(new), _scripts(old)
    for hook in INSTALL_HOOKS:
        if hook not in new_scripts or new_scripts[hook] == old_scripts.get(hook):
            continue
        verb = "added" if hook not in old_scripts else "changed"
        findings.append(
            Finding(
                rule="install-script",
                severity=Severity.HIGH,
                message=f"package.json {verb} a `{hook}` script ({origin})",
                path="package.json",
                evidence=[new_scripts[hook][:200]],
            )
        )
    return findings


def _remote_switch_findings(
    new_deps: dict[str, str], old_deps: dict[str, str], *, origin: str
) -> list[Finding]:
    """Existing dependencies that now come from a git URL, tarball URL or local path."""
    findings = []
    for name in sorted(set(new_deps) & set(old_deps)):
        new_spec, old_spec = new_deps[name], old_deps[name]
        if _REMOTE_SPEC_RE.match(new_spec) and new_spec != old_spec:
            findings.append(
                Finding(
                    rule="remote-dependency",
                    severity=Severity.MEDIUM,
                    message=f"dependency {name} is no longer a plain registry version ({origin})",
                    path="package.json",
                    evidence=[f"{name}: {old_spec} -> {new_spec}"],
                )
            )
    return findings


def _dependency_findings(new: dict, old: dict, *, origin: str) -> list[Finding]:
    findings = []
    new_deps, old_deps = _deps(new), _deps(old)
    added = sorted(set(new_deps) - set(old_deps))
    for name in added:
        spec = new_deps[name]
        if _REMOTE_SPEC_RE.match(spec):
            findings.append(
                Finding(
                    rule="remote-dependency",
                    severity=_remote_severity(spec),
                    message=f"new dependency {name} isn't a plain registry version ({origin})",
                    path="package.json",
                    evidence=[f"{name}: {spec}"],
                )
            )
    findings += _remote_switch_findings(new_deps, old_deps, origin=origin)
    if added:
        findings.append(
            Finding(
                rule="new-dependencies",
                severity=Severity.INFO,
                message=f"{len(added)} new runtime dependencies ({origin})",
                path="package.json",
                evidence=added[:10],
            )
        )
    return findings


# Bundlers put a content hash in chunk names: index.6pLw0FLK.js, cli-api-9v9AxcPO.js.
_CHUNK_HASH_RE = re.compile(r"[.-][A-Za-z0-9_-]{8}(?=\.[cm]?js$)")


def _renamed_chunks(new: FileMap, old: FileMap) -> dict[str, bytes]:
    """For each new hashed chunk, the chunk(s) of the same name that disappeared.

    Without this, a rebuilt chunk reads as a brand-new file and all its code as new. Only
    chunks that are gone from the new release count, so nothing is excused by a file that is
    still there."""
    gone: dict[str, list[bytes]] = {}
    for path in sorted(set(old) - set(new)):
        name, hashed = _CHUNK_HASH_RE.subn("", path)
        if hashed:
            gone.setdefault(name, []).append(old[path])
    renamed = {}
    for path in set(new) - set(old):
        name, hashed = _CHUNK_HASH_RE.subn("", path)
        if hashed and name in gone:
            renamed[path] = b"\n".join(gone[name])
    return renamed


def compare_releases(new: FileMap, old: FileMap, *, old_version: str) -> list[Finding]:
    """Findings for what release N added or changed compared with release N-1."""
    origin = f"new since {old_version}"
    findings: list[Finding] = []

    new_pkg, old_pkg = _package_json(new), _package_json(old)
    findings += _install_hook_findings(new_pkg, old_pkg, origin=origin)
    findings += _dependency_findings(new_pkg, old_pkg, origin=origin)

    entries = entry_points(new)
    renamed = _renamed_chunks(new, old)
    for path in sorted(new):
        data = new[path]
        before = old.get(path, renamed.get(path))
        if before == data:
            continue
        if (gyp := _native_build_finding(path, origin, data, before)) is not None:
            findings.append(gyp)
        if before is None:
            if (risky := risky_path_finding(path, origin=origin)) is not None:
                findings.append(risky)
            if is_binary(path, data):
                findings.append(
                    Finding(
                        rule="binary",
                        severity=Severity.MEDIUM,
                        message=f"{path} is a new binary file ({origin})",
                        path=path,
                    )
                )
                continue
        elif is_binary(path, data):
            if is_binary(path, before):
                # Native addons are rebuilt every release, but a swapped binary can't be
                # read like code: worth knowing about, not alarming on its own.
                severity, what = Severity.LOW, "binary file changed"
            else:
                severity, what = Severity.MEDIUM, "turned from text into a binary file"
            findings.append(
                Finding(
                    rule="binary", severity=severity, message=f"{path} {what} ({origin})", path=path
                )
            )
            continue
        findings += new_content_findings(path, data, before, origin=origin, entries=entries)
    return findings


def _is_expected_build_output(path: str, source: FileMap) -> bool:
    if _BUILD_DIR_RE.match(path) or _GENERATED_RE.search(path):
        return True
    stem, ext = posixpath.splitext(path)
    if ext.lower() in (".js", ".cjs", ".mjs"):
        # index.js generated from index.ts, or from src/index.ts.
        base = posixpath.basename(stem)
        for candidate_dir in (posixpath.dirname(path), "src", "lib"):
            for src_ext in _SOURCE_EXTS:
                if posixpath.join(candidate_dir, base + src_ext) in source:
                    return True
    return False


_BUILD_SCRIPT_RE = re.compile(
    r"^(?:prepare|prepack|prepublish|prepublishOnly|(?:pre)?(?:build|bundle|dist|compile|transpile))"
    r"(?:$|[:._-])"
)


def _has_build_step(pkg: dict) -> bool:
    return any(_BUILD_SCRIPT_RE.match(name) for name in _scripts(pkg))


_GYP_COMMAND_RE = re.compile(rb"<!@?\(")


def _native_build_finding(
    path: str, origin: str, data: bytes, before: bytes | None
) -> Finding | None:
    """npm runs ``node-gyp rebuild`` for any package with a binding.gyp, and gyp runs the
    commands inside ``<!(...)`` expansions, so binding.gyp is an install hook in disguise.

    New, or gaining command expansions: high. Otherwise edited: medium, since native packages
    do maintain it."""
    if posixpath.basename(path) != "binding.gyp":
        return None
    if before is None or len(_GYP_COMMAND_RE.findall(data)) > len(_GYP_COMMAND_RE.findall(before)):
        severity = Severity.HIGH
    else:
        severity = Severity.MEDIUM
    return Finding(
        rule="native-build-script",
        severity=severity,
        message=f"{path} runs at install time through node-gyp ({origin})",
        path=path,
    )


def compare_with_source(package: FileMap, source: FileMap, *, ref: str) -> list[Finding]:
    """Findings for tarball files that the repository at ``ref`` doesn't account for."""
    origin = f"not in the repository at {ref}"
    findings: list[Finding] = []

    pkg, repo_pkg = _package_json(package), _package_json(source)
    if "package.json" in source:
        findings += _install_hook_findings(pkg, repo_pkg, origin=f"not in the repository at {ref}")
        findings += _remote_switch_findings(
            _deps(pkg), _deps(repo_pkg), origin=f"repository has another spec at {ref}"
        )
        extra = sorted(set(_deps(pkg)) - set(_deps(repo_pkg)))
        if extra:
            findings.append(
                Finding(
                    rule="dependency-not-in-repo",
                    severity=Severity.MEDIUM,
                    message=f"published package.json has dependencies the repo doesn't ({ref})",
                    path="package.json",
                    evidence=extra[:10],
                )
            )
    builds = _has_build_step(repo_pkg) or any(p.endswith((".ts", ".tsx")) for p in source)

    entries = entry_points(package)
    unexplained: list[str] = []  # code the repository doesn't account for
    unbuilt: list[str] = []  # looks like build output, but no build script was recognised
    generated, modified = 0, []
    for path in sorted(package):
        data = package[path]
        if path == "package.json" or _is_doc(path, data, entries):
            continue
        in_repo = source.get(path)
        if in_repo is not None and in_repo.replace(b"\r\n", b"\n") == data.replace(b"\r\n", b"\n"):
            continue
        code = is_code(path, data, entries)
        if (gyp := _native_build_finding(path, origin, data, None)) is not None:
            # Absent from, or different from, the repository: always high.
            if in_repo is not None:
                gyp = replace(gyp, message=f"{path} runs at install time and differs from {ref}")
            findings.append(gyp)
        if in_repo is None:
            if (risky := risky_path_finding(path, origin=origin)) is not None:
                findings.append(risky)
            if builds and _is_expected_build_output(path, source):
                # Covered by the release-vs-release comparison instead: scanning a bundle
                # against hand-written sources would flag every release.
                generated += 1
            elif is_binary(path, data):
                findings.append(
                    Finding("binary", Severity.MEDIUM, f"{path} is a binary file ({origin})", path)
                )
            elif code:
                if _is_expected_build_output(path, source):
                    unbuilt.append(path)
                else:
                    unexplained.append(path)
                findings += new_content_findings(path, data, None, origin=origin, entries=entries)
            continue
        # The file is in the repository and the published copy differs: never excused as
        # build output, whatever its directory.
        if is_binary(path, data):
            findings.append(
                Finding(
                    "binary",
                    Severity.MEDIUM,
                    f"{path} is a binary file that differs from the repository at {ref}",
                    path,
                )
            )
            continue
        if code:
            modified.append(path)
        findings += new_content_findings(
            path, data, in_repo, origin=f"differs from {ref}", entries=entries
        )

    if unexplained:
        findings.append(
            Finding(
                rule="file-not-in-repo",
                severity=Severity.LOW if builds else Severity.HIGH,
                message=(
                    f"{len(unexplained)} code file(s) in the package are not in the repository"
                    + (
                        " (the project has a build step, so they may be generated)"
                        if builds
                        else ""
                    )
                ),
                evidence=unexplained[:10],
            )
        )
    if unbuilt:
        findings.append(
            Finding(
                rule="file-not-in-repo",
                severity=Severity.MEDIUM,
                message=(
                    f"{len(unbuilt)} file(s) look like build output but the repository has no "
                    "recognised build script"
                ),
                evidence=unbuilt[:10],
            )
        )
    if modified:
        findings.append(
            Finding(
                rule="file-differs-from-repo",
                severity=Severity.LOW if builds else Severity.MEDIUM,
                message=f"{len(modified)} code file(s) differ from the repository at {ref}",
                evidence=modified[:10],
            )
        )
    if generated:
        findings.append(
            Finding(
                rule="build-output",
                severity=Severity.INFO,
                message=f"{generated} file(s) look like build output and aren't in the repository",
            )
        )
    return findings
