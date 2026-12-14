# Maintainer mode

Run SupLens on a schedule in the repository of the package you maintain. Every hour it looks at
the releases published on npm since the last run and checks each one against the previous release
and against your repository. If a release looks wrong, for example a version you never tagged
that adds a `postinstall` script and reads `~/.npmrc`, it opens an issue in your repository, so
GitHub notifies you within the hour.

## Setup

Add `.github/workflows/suplens.yml` to your repository:

```yaml
name: SupLens

on:
  schedule:
    - cron: "17 * * * *" # every hour
  workflow_dispatch:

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
        with:
          since-hours: 2
```

That's it: no account, no server, and nothing leaves GitHub except requests to the npm registry.

## Options

| Input | Default | What it does |
| --- | --- | --- |
| `packages` | name in `package.json` | Space-separated npm packages to watch (useful for monorepos). |
| `manifest` | `package.json` | Where to read the package name from. |
| `since-hours` | `25` | How far back to look. Keep it longer than the schedule; an issue is only opened once per release. |
| `fail-on` | `suspicious` | `review` also raises an alarm for medium findings. |
| `create-issues` | `true` | Set to `false` to only fail the run and write the job summary. |
| `github-token` | `github.token` | Reads your source (private repositories work) and opens issues. |

## Good to know

- **Public repositories have public issues.** An issue only says that SupLens flagged the release
  and why. If you'd rather keep alarms private, set `create-issues: false` and rely on failed-run
  notifications.
- **Tag your releases** (`v1.2.3`, `1.2.3` or `name@1.2.3`) or publish from a clean Git checkout
  so npm records the commit. That is how SupLens matches a release to your code; a release with
  neither gets fewer checks.
- **False alarm?** Close the issue, and please
  [tell us](https://github.com/criptore/SupLens/issues/new?template=false_alarm.md) so the rules
  get better.
