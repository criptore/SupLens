# Benchmarks

Two questions: does SupLens catch real attacks, and how often does it cry wolf? Measured on
2026-12-24, before and after the rule changes that came out of this exercise.

| | Before | After |
| --- | --- | --- |
| Hijacked releases rated `suspicious` (of 1,370) | 726 (53%) | **1,354 (99%)** |
| Popular releases rated `suspicious` (of 2,958) | 10 (0.3%) | **13 (0.4%)** |
| Popular releases rated `review` (of 2,958) | 79 (2.7%) | **138 (4.7%)** |

**Read the 99% with care.** The new rules were written after looking at the misses in this same
set, so it says how well SupLens covers *known* attacks. Expect less on a new kind of attack.

## Real attacks

npm removes malicious versions, so they can't be downloaded any more. The samples come from the
[Datadog malicious packages dataset](https://github.com/DataDog/malicious-software-packages-dataset)
(Apache-2.0), which archives 1,448 releases of 1,004 legitimate packages that were taken over
between 2024 and 2026.

What is real and what is rebuilt:

- **Real:** the files of each release, and the registry metadata captured at the time (publisher,
  dates, provenance).
- **Rebuilt:** the `.tgz` around the files, which the dataset doesn't keep. Tarball-level checks
  (integrity, hidden entries) are therefore not covered.
- **Not covered:** the comparison with the GitHub repository. Only release vs. previous release
  is measured, which is the harder half: maintainer mode also flags any release without a
  matching commit or tag.

78 releases couldn't be replayed: for 76 the release to compare with is gone from npm too, and 2
have no metadata. SupLens reports those checks as incomplete. They are left out of the totals
above; counting them as misses gives 94% instead of 99%.

| Campaign | Replayed | Before | After |
| --- | --- | --- | --- |
| XRPL SDK (Apr 2025) | 5 | 0 | 0 (all `review`) |
| Gluestack / react-native-aria (Jun 2025) | 18 | 0 | 18 |
| eslint-config-prettier, `is` (Jul 2025) | 9 | 7 | 9 |
| Nx (Aug 2025) | 7 | 7 | 7 |
| debug, ansi-styles and others (8 Sep 2025) | 14 | 14 | 14 |
| Shai-Hulud (14-16 Sep 2025) | 372 | 158 | 371 |
| Shai-Hulud 2 (24 Nov 2025) | 414 | 282 | 414 |
| @emilgroup, @opengov and others (Mar 2026) | 79 | 34 | 79 |
| axios (31 Mar 2026) | 1 | 0 | 1 |
| TanStack and others (11-12 May 2026) | 163 | 102 | 163 |
| AntV (19 May 2026) | 51 | 25 | 51 |
| Mastra (17 Jun 2026) | 119 | 1 | 119 |

Campaigns are grouped by discovery date in the dataset. The remaining releases belong to smaller
incidents.

### What the misses taught us

- **The payload is in a brand-new dependency.** axios 1.14.1 only added `plain-crypto-js`, created
  18 hours earlier. SupLens now looks up the age of every new dependency.
- **The previous release is malicious too.** Worms publish several versions within minutes, and
  comparing one with the next shows nothing new. The baseline is now a release that was at least
  3 days old, when there is one.
- **Provenance disappears.** axios and Mastra are published from CI with an attestation; the
  hijacked versions came from a personal token, without one.
- **The payload is on GitHub, not on npm.** Part of the May 2026 wave only added an optional
  dependency on a GitHub commit, and the hijacked OpenSearch releases even had valid provenance.
  A new dependency on a git or tarball URL is now `suspicious` on its own.
- **The code is hidden from the eye**, behind 800 spaces on an existing line (Gluestack) or in
  invisible Unicode characters.

### Still missed

- **xrpl** and **@solana/web3.js** are only `review`: a few lines sending private keys to a new
  domain look like any other network call.
- **Packages whose every older version is malicious too**: there is nothing clean to compare with.
- Two `@rxap/ngx-bootstrap` releases show no visible payload; they may not be malicious at all.

## False alarms

The three latest stable releases of the 1,000 most downloaded packages (list from
[`npm-high-impact`](https://www.npmjs.com/package/npm-high-impact)), presumed clean.

The 13 `suspicious` ones:

| Why | Releases |
| --- | --- |
| Provenance dropped: published by hand after a CI release | fastq, ts-api-utils, @noble/hashes, why-is-node-running, @octokit/openapi-types |
| Binary over the 64 MB limit | @next/swc-linux-x64-gnu (3 releases) |
| `postinstall` script really changed | unrs-resolver (2 releases) |
| Code mentions `.npmrc` | napi-postinstall (2 releases) |
| New dependency created the same day | fast-levenshtein |

Most `review` verdicts come from a new dependency created recently by the same maintainers.

The comparison with GitHub was checked by hand on the latest release of 8 popular packages (axios,
debug, @ctrl/tinycolor, express, semver, zod, commander, chalk): all `ok`.

## Run it yourself

> ⚠️ The attack samples are **live malware**. The script only reads them, but use a throwaway
> machine or container, never extract them by hand into a project, and never commit them.

```bash
pip install -e .
python benchmarks/false_alarms.py --top 1000 --releases 3

git clone --depth 1 https://github.com/DataDog/malicious-software-packages-dataset
python benchmarks/replay_attacks.py malicious-software-packages-dataset
```

Downloads are cached in `~/.cache/suplens-bench` (`SUPLENS_BENCH_CACHE` to change it). The full
dataset takes several GB. `--every 20` replays one sample in 20, and `--only axios` a single package.
