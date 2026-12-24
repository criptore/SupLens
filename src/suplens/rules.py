"""Static rules: patterns that legitimate releases rarely *add*, and malware often does.

Rules never execute anything. Content rules run on the text of code files; SupLens only reports
matches that are new compared with a baseline (the previous release, or the repository), so a
library that has always made HTTP calls isn't flagged for it on every release.
"""

from __future__ import annotations

import json
import math
import posixpath
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass

from suplens.findings import Finding, Severity

CODE_EXTENSIONS = {
    ".js", ".cjs", ".mjs", ".jsx", ".ts", ".cts", ".mts", ".tsx",
    ".sh", ".bash", ".ps1", ".bat", ".cmd", ".py", ".rb", ".pl",
}  # fmt: skip
BINARY_EXTENSIONS = {".node", ".exe", ".dll", ".so", ".dylib", ".wasm", ".bin"}
_BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

INSTALL_HOOKS = (
    "preinstall",
    "install",
    "postinstall",
    "preuninstall",
    "uninstall",
    "postuninstall",
)


@dataclass(frozen=True)
class ContentRule:
    id: str
    severity: Severity
    message: str
    pattern: re.Pattern[str]


def _rx(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


CONTENT_RULES: tuple[ContentRule, ...] = (
    ContentRule(
        "credential-files",
        Severity.HIGH,
        "reads credential files (npm, SSH, cloud, git)",
        _rx(
            r"""\.npmrc\b|\.ssh/|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.git-credentials"""
            r"""|\.docker/config\.json|\.kube/config|\.config/gh/hosts|\bwallet\.dat\b"""
        ),
    ),
    ContentRule(
        "exfiltration-endpoint",
        Severity.HIGH,
        "talks to a service commonly used to exfiltrate data",
        _rx(
            r"webhook\.site|discord(?:app)?\.com/api/webhooks|pipedream\.net|requestbin"
            r"|\binteract\.sh|\.oast\.(?:fun|me|pro|live|site|online)|ngrok-free\.app|\.ngrok\.io"
            r"|api\.telegram\.org/bot"
        ),
    ),
    ContentRule(
        "cloud-metadata",
        Severity.HIGH,
        "queries the cloud instance metadata service",
        _rx(r"169\.254\.169\.254|metadata\.google\.internal"),
    ),
    ContentRule(
        "secret-scanner",
        Severity.HIGH,
        "runs a secret scanner (used by worms to harvest tokens)",
        _rx(r"\btrufflehog\b|\bgitleaks\b"),
    ),
    ContentRule(
        "ci-token",
        Severity.MEDIUM,
        "reads CI or registry tokens",
        _rx(
            r"\b(?:NPM_TOKEN|NODE_AUTH_TOKEN|GITHUB_TOKEN|GH_TOKEN|AWS_SECRET_ACCESS_KEY"
            r"|ACTIONS_ID_TOKEN_REQUEST_(?:TOKEN|URL)|ACTIONS_RUNTIME_TOKEN)\b"
        ),
    ),
    ContentRule(
        "env-dump",
        Severity.MEDIUM,
        "collects the whole environment",
        _rx(
            r"JSON\.stringify\(\s*process\.env\b|Object\.(?:keys|entries|values)\(\s*process\.env\b"
            r"|\.\.\.process\.env\b|os\.environ\.copy\(\)|dict\(os\.environ\)"
        ),
    ),
    ContentRule(
        "child-process",
        Severity.MEDIUM,
        "spawns processes",
        _rx(
            r"""require\(\s*['"](?:node:)?child_process['"]\s*\)"""
            r"""|from\s+['"](?:node:)?child_process['"]|\b(?:execSync|spawnSync|execFileSync)\("""
            r"""|\bBun\.spawn\b|\bsubprocess\.(?:run|Popen|call)\("""
        ),
    ),
    ContentRule(
        "network",
        Severity.MEDIUM,
        "makes network requests",
        _rx(
            r"""require\(\s*['"](?:node:)?(?:https?|net|tls|dgram|dns)['"]\s*\)"""
            r"""|from\s+['"](?:node:)?(?:https?|net|tls|dgram|dns)['"]"""
            r"""|\bfetch\(\s*['"`]https?://|\bnew\s+WebSocket\(|\bXMLHttpRequest\b"""
            r"""|\b(?:curl|wget)\s+(?:-\w+\s+)*https?://"""
        ),
    ),
    ContentRule(
        "github-api-write",
        Severity.MEDIUM,
        "uses the GitHub API to create repositories, workflows or runners",
        _rx(
            r"api\.github\.com/(?:user/repos|repos/[^\s'\"`]+/(?:actions|contents|git/refs))"
            r"|registration-token|/actions/runners"
        ),
    ),
    ContentRule(
        "npm-publish",
        Severity.MEDIUM,
        "publishes to npm from code (how worms spread)",
        _rx(
            r"\bnpm\s+(?:publish|whoami|token\s+create)\b|registry\.npmjs\.org/-/(?:whoami|npm/v1/tokens)"
        ),
    ),
    ContentRule(
        "decode-and-run",
        Severity.HIGH,
        "decodes a payload and evaluates it",
        # Function is matched case-sensitively: `function(` is everywhere in minified code.
        _rx(
            r"""(?:eval|(?-i:Function))\s*\([^\n]{0,200}(?:atob\(|Buffer\.from\([^)]*['"](?:base64|hex)['"])"""
            r"""|(?:atob\(|Buffer\.from\([^)]*['"](?:base64|hex)['"])[^\n]{0,200}\b(?:eval|(?-i:Function))\s*\("""
            r"""|exec\(\s*base64\.b64decode"""
        ),
    ),
    ContentRule(
        "dynamic-code",
        Severity.LOW,
        "evaluates code built at runtime",
        _rx(r"\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn(?:New|This)?Context\("),
    ),
    ContentRule(
        "hidden-code",
        Severity.HIGH,
        "hides code from reviewers (pushed far off-screen, or in invisible characters)",
        # Code after a long run of spaces on a line that already has some, or a long run of
        # Unicode variation selectors, which render as nothing and can encode any bytes.
        _rx(r"[;,)}\]'\"\w][ \t]{200,}(?=[^\s/*])|[\ufe00-\ufe0f\U000e0100-\U000e01ef]{20,}"),
    ),
    ContentRule(
        "runtime-download",
        Severity.MEDIUM,
        "downloads and installs a runtime or binary",
        _rx(r"bun\.sh/install|deno\.land/install|\|\s*(?:ba)?sh\b|\biwr\b[^\n]{0,80}\biex\b"),
    ),
)

_OBFUSCATOR_RE = re.compile(r"\b_0x[0-9a-f]{4,6}\b")
_BLOB_RE = re.compile(r"[A-Za-z0-9+/=]{400,}|(?:\\x[0-9a-fA-F]{2}){100,}")

MAX_EVIDENCE = 3
_SNIPPET = 60


def _norm(path: str) -> str:
    path = path.strip()
    return posixpath.normpath(path) if path else path


def _strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [s for v in value.values() for s in _strings(v)]
    if isinstance(value, list):
        return [s for v in value for s in _strings(v)]
    return []


def entry_points(files: Mapping[str, bytes]) -> frozenset[str]:
    """Files that package.json makes runnable: main, module, browser, bin, exports, and
    any packaged file named in a script (``node setup``, ``sh ./install``)."""
    raw = files.get("package.json")
    if raw is None:
        return frozenset()
    try:
        pkg = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError:
        return frozenset()
    if not isinstance(pkg, dict):
        return frozenset()
    targets = []
    for key in ("main", "module", "browser", "bin", "exports"):
        targets += _strings(pkg.get(key))
    found = {_norm(t) for t in targets if t}
    for script in _strings(pkg.get("scripts")):
        for token in re.split(r"[\s;&|()<>=\"']+", script):
            if token and _norm(token) in files:
                found.add(_norm(token))
    return frozenset(p for p in found if p in files)


def is_code(path: str, data: bytes | None = None, entries: frozenset[str] = frozenset()) -> bool:
    """Code by extension, by shebang, by being a package.json entry point, or an
    extensionless text file (install scripts often have no extension)."""
    ext = posixpath.splitext(path)[1].lower()
    if ext in CODE_EXTENSIONS or path in entries:
        return True
    if data is None:
        return False
    if data.startswith(b"#!"):
        return True
    return ext == "" and not is_binary(path, data)


def is_binary(path: str, data: bytes) -> bool:
    if posixpath.splitext(path)[1].lower() in BINARY_EXTENSIONS:
        return True
    head = data[:8192]
    return head.startswith(_BINARY_MAGIC) or b"\x00" in head


def decode(data: bytes) -> str:
    return data.decode("utf-8", errors="replace").replace("\r\n", "\n")


def _snippet(text: str, start: int, end: int) -> str:
    left = max(0, start - _SNIPPET)
    right = min(len(text), end + _SNIPPET)
    snippet = text[left:right].replace("\n", " ").strip()
    return ("…" if left else "") + snippet + ("…" if right < len(text) else "")


def _entropy(s: str) -> float:
    counts = Counter(s)
    return -sum(c / len(s) * math.log2(c / len(s)) for c in counts.values())


def content_matches(text: str) -> dict[str, dict[str, str]]:
    """``{rule_id: {normalised match: snippet}}`` for every rule hit in ``text``."""
    hits: dict[str, dict[str, str]] = {}
    for rule in CONTENT_RULES:
        for m in rule.pattern.finditer(text):
            key = m.group(0).lower()
            hits.setdefault(rule.id, {}).setdefault(key, _snippet(text, m.start(), m.end()))
    obfuscated = len(set(_OBFUSCATOR_RE.findall(text)))
    if obfuscated >= 20:
        first = _OBFUSCATOR_RE.search(text)
        assert first is not None
        hits["obfuscated"] = {
            "_0x": f"{obfuscated} distinct _0x… identifiers: "
            + _snippet(text, first.start(), first.end())
        }
    for m in _BLOB_RE.finditer(text):
        blob = m.group(0)
        if _entropy(blob) >= 4.5:
            hits.setdefault("encoded-blob", {}).setdefault(
                f"{len(blob)}:{blob[:32]}", f"{len(blob)}-char encoded blob: {blob[:48]}…"
            )
    return hits


_EXTRA_RULES = {
    "obfuscated": (Severity.HIGH, "is obfuscated (javascript-obfuscator style identifiers)"),
    "encoded-blob": (Severity.MEDIUM, "embeds a long encoded blob"),
}


def rule_info(rule_id: str) -> tuple[Severity, str]:
    for rule in CONTENT_RULES:
        if rule.id == rule_id:
            return rule.severity, rule.message
    return _EXTRA_RULES[rule_id]


def new_content_findings(
    path: str,
    new: bytes,
    old: bytes | None,
    *,
    origin: str,
    entries: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Findings for rule hits in ``new`` that ``old`` didn't already have.

    ``origin`` says what the baseline is, e.g. "since 1.2.3" or "not in the repository".
    """
    if not is_code(path, new, entries) or is_binary(path, new):
        return []
    new_hits = content_matches(decode(new))
    old_hits = content_matches(decode(old)) if old is not None else {}
    findings = []
    for rule_id, matches in new_hits.items():
        fresh = [snip for key, snip in matches.items() if key not in old_hits.get(rule_id, {})]
        if not fresh:
            continue
        severity, message = rule_info(rule_id)
        if rule_id == "encoded-blob" and rule_id in old_hits:
            severity = Severity.LOW  # embedded assets (WebAssembly, tables) change every release
        findings.append(
            Finding(
                rule=rule_id,
                severity=severity,
                message=f"{path} {message} ({origin})",
                path=path,
                evidence=fresh[:MAX_EVIDENCE],
            )
        )
    # Reading credentials and talking to the network in the same new code is the classic
    # token-stealer shape: escalate it to a single, explicit finding.
    rules = {f.rule for f in findings}
    if rules & {"credential-files", "ci-token", "env-dump"} and rules & {
        "network",
        "exfiltration-endpoint",
        "github-api-write",
    }:
        findings.append(
            Finding(
                rule="exfiltration-shape",
                severity=Severity.HIGH,
                message=f"{path} reads secrets and sends data over the network ({origin})",
                path=path,
            )
        )
    return findings


RISKY_PATHS = (
    (re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$"), "a GitHub Actions workflow"),
    (re.compile(r"(^|/)\.(?:claude|cursor|windsurf|gemini)/"), "coding agent configuration"),
    (
        re.compile(r"(^|/)\.mcp\.json$|(^|/)\.vscode/(?:tasks|settings)\.json$"),
        "editor or agent config",
    ),
    (re.compile(r"(^|/)\.npmrc$"), "an .npmrc file"),
)


def risky_path_finding(path: str, *, origin: str) -> Finding | None:
    for pattern, what in RISKY_PATHS:
        if pattern.search(path):
            return Finding(
                rule="risky-file",
                severity=Severity.MEDIUM,
                message=f"{path} is {what}, which can run code on a developer machine ({origin})",
                path=path,
            )
    return None
