# SupLens

**Know when a release of your package doesn't match your code.**

> ⚠️ Alpha. The comparison engine and maintainer mode work; rules are still being tuned on real
> releases. Expect false alarms and please [report them](https://github.com/criptore/SupLens/issues/new?template=false_alarm.md).

## Why

Since 2025, worms like Shai-Hulud have turned one stolen npm token into hundreds of poisoned
packages. In May 2026, Mini Shai-Hulud shipped malicious versions with *valid* SLSA provenance:
a signature tells you where a package was built, not what it does.

The people best placed to spot a fake release are the maintainers themselves, yet most security
tools are built for the companies that *consume* packages. If your account is hijacked tonight, who
tells you that a version you never wrote just went out under your name?

## What SupLens does

For every new version of a package you maintain, SupLens compares:

1. **The published tarball vs. your Git tag.** A file present in the package but absent from your
   repository is a strong signal.
2. **Version N vs. an earlier version** (at least 3 days old when possible, because worms publish
   several versions in a row). New install scripts, new network calls, reads of `~/.npmrc`, SSH
   keys or environment variables, obfuscated code, unexpected binaries.

If something looks off, it opens an issue in your repository, so you hear about it in minutes,
not from a blog post a week later.

It runs as a **scheduled GitHub Action inside your own repo**: no account, no server, no data
leaves GitHub.

## Quick start

### Watch your own package (maintainer mode)

Add this workflow to your package's repository. Details and options are in
[docs/maintainer-mode.md](docs/maintainer-mode.md).

```yaml
# .github/workflows/suplens.yml
name: SupLens
on:
  schedule:
    - cron: "17 * * * *"
  workflow_dispatch:
concurrency: suplens # one run at a time, so overlapping runs can't open the same issue twice
permissions:
  contents: read
  issues: write
jobs:
  watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - uses: criptore/SupLens@main
```

### Check any release from the command line

```bash
pip install git+https://github.com/criptore/SupLens
suplens check axios@latest
suplens check @tanstack/query-core@5.62.0 --json
```

```text
widget@1.0.1
  compared with 1.0.0

[HIGH]   package.json added a `postinstall` script (new since 1.0.0)
           node bundle.js
[HIGH]   bundle.js reads credential files (npm, SSH, cloud, git) (new since 1.0.0)
           const t = require('fs').readFileSync(process.env.HOME + '/.npmrc');…
[HIGH]   bundle.js talks to a service commonly used to exfiltrate data (new since 1.0.0)
[MEDIUM] the release says it was built from commit f00d, which acme/widget doesn't have
...

SUSPICIOUS: this release needs attention now
```

Exit codes: `0` ok, `1` flagged (`--fail-on review` to be stricter), `2` usage error, `3` error.
`suplens check --help` lists the options (`--previous`, `--repo`, `--ref`, `--no-source`, `--all`).

## How it decides

| Check | Examples of what gets flagged |
| --- | --- |
| Release vs. previous release | new `preinstall`/`postinstall` hooks, new binaries, new workflow or coding agent config files, dependencies from git URLs, new code that reads `~/.npmrc` or SSH keys, dumps `process.env`, calls webhook or tunnel services, spawns processes, or is obfuscated or hidden off-screen; a dependency created days before the release; provenance that disappears |
| Release vs. repository | the commit npm recorded (`gitHead`) doesn't exist, no matching tag, install hooks or dependencies that aren't in the repo's `package.json`, code files that aren't in the repo |

On 1,370 real hijacked releases from 2024 to 2026 (axios, Shai-Hulud…), SupLens rates 99%
`suspicious`, against 0.4% of the releases of the 1,000 most downloaded packages. The rules were
tuned on those same attacks: see [docs/benchmarks.md](docs/benchmarks.md) for the method, the
limits and what is still missed.

Only patterns that are **new** compared with the baseline count, so a library that has always used
`child_process` isn't flagged on every release. Build output (`dist/`, `lib/`, files compiled from
TypeScript) isn't expected in the repository and is checked release against release instead.

## Roadmap

- [x] Project skeleton, license, CI
- [x] `suplens check <package>@<version>`: release vs. previous release, release vs. repository
- [x] Maintainer mode: scheduled GitHub Action that watches your packages and opens issues
- [x] Replays of real attacks (axios, Shai-Hulud, Mini Shai-Hulud)
- [x] Measure false alarms on the most downloaded packages and tune the rules
- [ ] Later: PyPI, an LLM second opinion on suspicious diffs, consumer-side checks on Dependabot PRs

## Development

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check . && ruff format --check .
```

## Safety rules

SupLens only does **static analysis**: it reads package files, it never runs them. It never
collects or stores credentials leaked by malware, even when they are public.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability in SupLens itself, see
[SECURITY.md](SECURITY.md).

## License

[Apache-2.0](LICENSE)
